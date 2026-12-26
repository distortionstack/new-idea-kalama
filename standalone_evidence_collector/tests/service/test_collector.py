import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from standalone_evidence_collector.providers import ObservationBatch, ProviderResult, ProviderSpec, StaticProviderRegistry
from standalone_evidence_collector.service import (
    CollectionPlanContext,
    EvidenceCollectorService,
)
from standalone_evidence_collector.service.collector import CollectionServiceError, _select_report
from standalone_evidence_collector.validation import validate_bundle


def uid():
    return str(uuid4())


def limits(**overrides):
    value = {
        "max_candidates": 100,
        "max_candidate_expansions": 20,
        "max_network_requests": 0,
        "max_download_bytes": 0,
        "max_snapshot_bytes": 100_000,
        "max_collection_duration_seconds": 10,
        "max_parallelism": 1,
        "max_provider_timeout_seconds": 1,
        "max_retries_per_task": 0,
    }
    value.update(overrides)
    return value


def report():
    return {
        "SchemaVersion": 2,
        "ArtifactName": "example/image:1",
        "ArtifactID": "sha256:" + "a" * 64,
        "Results": [{
            "Target": "example/image:1 (debian 12)",
            "Class": "os-pkgs",
            "Type": "debian",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2026-0001",
                "PkgName": "openssl",
                "InstalledVersion": "3.0.1",
                "FixedVersion": "3.0.2",
                "PkgIdentifier": {"PURL": "pkg:deb/debian/openssl@3.0.1"},
            }, {
                "VulnerabilityID": "CVE-2026-0002",
                "PkgName": "curl",
                "InstalledVersion": "8.0.0",
                "FixedVersion": "8.0.1",
            }],
        }],
        "Metadata": {"OS": {"Family": "debian", "Name": "debian", "Version": "12"}, "ImageConfig": {"architecture": "amd64"}},
    }


class EchoProvider:
    def __init__(self):
        self.inputs = None

    def collect(self, _context, package):
        self.inputs = copy.deepcopy(dict(package.inputs))
        return ProviderResult(
            provider_result_id=uid(),
            task_id=package.task_id,
            attempt_id=package.attempt_id,
            provider_name=package.provider_id,
            provider_version="1.0.0",
            status="COLLECTED",
            output=ObservationBatch(()),
            raw_snapshot_ids=(),
        )


class Planner:
    def __init__(self, provider_id):
        self.provider_id = provider_id
        self.context = None

    def plan(self, context: CollectionPlanContext):
        self.context = context
        return [{
            "task_definition_id": uid(),
            "name": "test-provider",
            "provider_id": self.provider_id,
            "provider_version": "1.0.0",
            "provider_kind": "manual",
            "requested_predicates": ["component.name"],
            "prerequisites": [],
            "read_only": True,
            "timeout_seconds": 1,
        }]


class CollectionServiceTests(unittest.TestCase):
    def test_cve_package_selection_reaches_trivy_import(self):
        service = EvidenceCollectorService()
        result = service.collect(
            target_image={"reference": "example/image:1"},
            trivy_report=report(),
            finding_selection={"cve": "CVE-2026-0001", "component_name": "openssl"},
            resource_limits=limits(),
        )
        try:
            self.assertTrue(validate_bundle(result.bundle).valid)
            ids = {item["value"]["value"] for item in result.bundle["observations"] if item["predicate"] == "vulnerability.id"}
            names = {item["value"]["value"] for item in result.bundle["observations"] if item["predicate"] == "component.name"}
            self.assertEqual({"CVE-2026-0001"}, ids)
            self.assertEqual({"openssl"}, names)
        finally:
            result.close()

    def test_cve_package_selector_matches_one_occurrence_and_rejects_missing_or_ambiguous_targets(self):
        selected = _select_report(report(), {
            "cve": "CVE-2026-0001",
            "component_name": "openssl",
            "installed_version": "3.0.1",
            "purl": "pkg:deb/debian/openssl@3.0.1",
        })
        vulnerabilities = [v for result in selected["Results"] for v in result.get("Vulnerabilities", [])]
        self.assertEqual(["CVE-2026-0001"], [v["VulnerabilityID"] for v in vulnerabilities])

        with self.assertRaisesRegex(CollectionServiceError, "not found"):
            _select_report(report(), {"cve": "CVE-2026-0001", "component_name": "curl"})

        ambiguous = report()
        duplicate = copy.deepcopy(ambiguous["Results"][0]["Vulnerabilities"][0])
        ambiguous["Results"].append({"Vulnerabilities": [duplicate]})
        with self.assertRaisesRegex(CollectionServiceError, "ambiguous"):
            _select_report(ambiguous, {"cve": "CVE-2026-0001", "component_name": "openssl"})

    def test_default_service_collects_selected_trivy_report_and_assembles_valid_bundle(self):
        service = EvidenceCollectorService()
        result = service.collect(
            target_image={"identity_kind": "image", "reference": "example/image:1", "digest": "sha256:" + "a" * 64},
            trivy_report=report(),
            finding_selection="CVE-2026-0002",
            resource_limits=limits(),
            collection_policy={"requested_at": "2026-12-06T00:00:00Z"},
        )
        try:
            self.assertEqual("1.0.0", result.bundle["contract_version"])
            self.assertEqual("COLLECTED", result.collection_status)
            self.assertTrue(validate_bundle(result.bundle), validate_bundle(result.bundle).issues)
            self.assertEqual(1, len(result.bundle["provider_results"]))
            predicates = {item["predicate"] for item in result.bundle["observations"]}
            self.assertIn("vulnerability.id", predicates)
            self.assertEqual({"CVE-2026-0002"}, {
                item["value"]["value"] for item in result.bundle["observations"] if item["predicate"] == "vulnerability.id"
            })
            self.assertEqual(1, len(result.evidence_store.list_sources()))
            self.assertEqual(1, len(result.evidence_store.list_snapshots()))
        finally:
            result.close()

    def test_explicit_v1_rejects_candidate_identities_before_assembly(self):
        with TemporaryDirectory() as directory:
            service = EvidenceCollectorService(database_path=Path(directory) / "evidence.sqlite3")
            service.identity_registry.register_candidate(
                "package", "openssl", identity={"name": "openssl", "version": "3.0.2", "ecosystem": "deb"}
            )
            try:
                with self.assertRaisesRegex(CollectionServiceError, "candidate/resource evidence requires Evidence Contract 2.0.0"):
                    service.collect(
                        target_image={"reference": "example/image:1"},
                        trivy_report=report(),
                        finding_selection="CVE-2026-0001",
                        resource_limits=limits(),
                        collection_policy={"contract_version": "1.0.0"},
                    )
            finally:
                service.evidence_store.close()

    def test_json_text_report_is_parsed_before_provider_dispatch(self):
        service = EvidenceCollectorService()
        result = service.collect(
            target_image={"reference": "example/image:1"},
            trivy_report=json.dumps(report()),
            finding_selection="CVE-2026-0002",
            resource_limits=limits(),
            collection_policy={"requested_at": "2026-12-06T00:00:00Z"},
        )
        try:
            self.assertEqual("COLLECTED", result.collection_status)
            self.assertTrue(validate_bundle(result.bundle).valid)
        finally:
            result.close()

    def test_injected_planner_receives_supporting_evidence_and_uses_sqlite_storage(self):
        provider = EchoProvider()
        registry = StaticProviderRegistry([ProviderSpec(
            provider_id="test-provider",
            provider_version="1.0.0",
            provider_kind="manual",
            provider=provider,
            supported_predicates=("component.name",),
        )])
        planner = Planner("test-provider")
        with TemporaryDirectory() as directory:
            service = EvidenceCollectorService(
                provider_registry=registry,
                planner=planner,
                database_path=Path(directory) / "evidence.sqlite3",
            )
            result = service.collect(
                target_image={"reference": "non-hardcoded/image:2"},
                trivy_report=report(),
                supporting_evidence={"pom": {"path": "pom.xml"}},
                collection_policy={"requested_at": "2026-12-06T00:00:00Z"},
                resource_limits=limits(),
            )
            self.assertEqual("FAILED", result.collection_status)
            self.assertEqual("non-hardcoded/image:2", planner.context.target_image["reference"])
            self.assertEqual({"pom": {"path": "pom.xml"}}, provider.inputs["supporting_evidence"])
            self.assertTrue((Path(directory) / "evidence.sqlite3").exists())
            result.close()

    def test_unknown_provider_is_blocked_without_provider_dispatch(self):
        service = EvidenceCollectorService()
        result = service.collect(
            target_image={"reference": "blocked/image:1"},
            trivy_report=report(),
            collection_policy={
                "requested_at": "2026-12-06T00:00:00Z",
                "task_definitions": [{
                    "task_definition_id": uid(),
                    "name": "missing",
                    "provider_id": "not-registered",
                    "provider_kind": "manual",
                    "requested_predicates": ["component.name"],
                    "prerequisites": [],
                    "read_only": True,
                    "timeout_seconds": 1,
                }],
            },
            resource_limits=limits(),
        )
        try:
            self.assertEqual("FAILED", result.collection_status)
            self.assertEqual("BLOCKED", result.bundle["tasks"][0]["state"])
            self.assertEqual("INVALID_REQUEST", result.bundle["errors"][0]["code"])
            self.assertEqual([], result.bundle["observations"])
        finally:
            result.close()

    def test_explicit_zero_candidate_limit_preserves_policy_block(self):
        service = EvidenceCollectorService()
        result = service.collect(
            target_image={"reference": "limited/image:1"},
            trivy_report=report(),
            resource_limits=limits(max_candidates=0),
            collection_policy={"requested_at": "2026-12-06T00:00:00Z"},
        )
        try:
            self.assertEqual("FAILED", result.collection_status)
            self.assertEqual("POLICY_BLOCKED", result.bundle["errors"][0]["code"])
            self.assertEqual("REJECTED", result.bundle["attempts"][0]["fact_publication"])
            self.assertEqual([], result.bundle["observations"])
        finally:
            result.close()

    def test_provider_results_persist_reproducibility_metadata(self):
        service = EvidenceCollectorService()
        result = service.collect(
            target_image={"reference": "repro/image:1"},
            trivy_report=report(),
            finding_selection="CVE-2026-0002",
            collection_policy={
                "requested_at": "2026-12-06T00:00:00Z",
                "source_revision": "test-revision",
            },
            resource_limits=limits(),
        )
        try:
            metadata = result.bundle["provider_results"][0]["collection_metadata"]["reproducibility"]
            self.assertEqual("test-revision", metadata["source_revision"])
            self.assertEqual("CVE-2026-0002", metadata["invocation_parameters"]["finding_selection"])
            self.assertEqual("sha256", metadata["input_hashes"]["trivy_report"]["algorithm"])
            self.assertEqual(
                result.bundle["provider_results"][0]["provider_result_id"],
                result.bundle["provider_results"][0]["collection_metadata"]["provider_execution"]["provider_result_id"],
            )
        finally:
            result.close()


if __name__ == "__main__":
    unittest.main()
