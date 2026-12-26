import copy
import hashlib
import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from standalone_evidence_collector.bundle import EvidenceBundleAssembler
from standalone_evidence_collector.identity import IdentityRegistry
from standalone_evidence_collector.providers import (
    ObservationBatch,
    ProviderContext,
    ProviderResult,
    ProviderSpec,
    ProviderWorkPackage,
    ResourceLimits,
    StaticProviderRegistry,
)
from standalone_evidence_collector.providers.adapters.candidate_availability import (
    CANDIDATE_AVAILABILITY_SPEC,
)
from standalone_evidence_collector.providers.adapters.component_identity import (
    COMPONENT_IDENTITY_PROVIDER_SPEC,
)
from standalone_evidence_collector.providers.adapters.image_binding import (
    image_binding_specification,
)
from standalone_evidence_collector.providers.adapters.package_context import PACKAGE_CONTEXT_SPEC
from standalone_evidence_collector.providers.adapters.trivy_import import trivy_import_specification
from standalone_evidence_collector.scheduler import Scheduler
from standalone_evidence_collector.serialization import canonical_bytes, with_bundle_digest
from standalone_evidence_collector.storage import EvidenceStore
from standalone_evidence_collector.validation import (
    validate_bundle,
    validate_timeout_and_superseded_rejection,
)


REQUEST_ID = "00000000-0000-4000-8000-000000000001"
TARGET_ID = "00000000-0000-4000-8000-000000000002"
COMPONENT_ID = "00000000-0000-4000-8000-000000000003"
CANDIDATE_ID = "00000000-0000-4000-8000-000000000004"
RESOURCE_ID = "00000000-0000-4000-8000-000000000005"
SOURCE_ID = "00000000-0000-4000-8000-000000000006"
ACQUISITION_ID = "00000000-0000-4000-8000-000000000007"
CONTENT_ID = "00000000-0000-4000-8000-000000000008"
SNAPSHOT_ID = "00000000-0000-4000-8000-000000000009"
EVIDENCE_ID = "00000000-0000-4000-8000-000000000010"
DIRECT_TASK_ID = "00000000-0000-4000-8000-000000000011"
DIRECT_ATTEMPT_ID = "00000000-0000-4000-8000-000000000012"

TASK_DEFINITION_IDS = {
    "trivy-import": "00000000-0000-4000-8000-000000000021",
    "trivy-image-binding": "00000000-0000-4000-8000-000000000022",
    "component-identity": "00000000-0000-4000-8000-000000000023",
    "package-context": "00000000-0000-4000-8000-000000000024",
    "candidate-availability": "00000000-0000-4000-8000-000000000025",
}

IMAGE_DIGEST = "sha256:" + "b" * 64
PURL = "pkg:apk/alpine/openssl@3.1.4"
OBSERVED_AT = "2026-12-06T00:00:01Z"


class _ImmediateProvider:
    def collect(self, _context, work_package):
        return ProviderResult(
            provider_result_id="00000000-0000-4000-8000-000000000031",
            task_id=work_package.task_id,
            attempt_id=work_package.attempt_id,
            provider_name=work_package.provider_id,
            provider_version="1.0.0",
            status="COLLECTED",
            output=ObservationBatch(()),
            raw_snapshot_ids=(),
        )


class _MonotonicDeadline:
    def __init__(self):
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return 0.0 if self.calls == 1 else 2.0


class G5VerticalSliceIntegrationTests(unittest.TestCase):
    def _report(self):
        return {
            "SchemaVersion": 2,
            "ArtifactName": "alpine:3.19",
            "ArtifactID": IMAGE_DIGEST,
            "Results": [
                {
                    "Target": "alpine:3.19 (alpine 3.19)",
                    "Class": "os-pkgs",
                    "Type": "apk",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-0001",
                            "PkgName": "openssl",
                            "InstalledVersion": "3.1.4",
                            "FixedVersion": "3.1.5",
                            "PkgIdentifier": {"PURL": PURL},
                        }
                    ],
                }
            ],
            "Metadata": {
                "OS": {"Family": "alpine", "Name": "alpine", "Version": "3.19"},
                "ImageConfig": {"architecture": "amd64"},
            },
        }

    def _lineage(self, data):
        digest = hashlib.sha256(data).hexdigest()
        return {
            "source": {
                "source_identity_id": SOURCE_ID,
                "source_key": self._key({"uri": "file:///fixtures/trivy.json"}, "source"),
                "source_type": "scanner",
                "authority": "trivy-import",
                "locator": {"kind": "uri", "value": "file:///fixtures/trivy.json"},
                "trust": "trusted",
            },
            "acquisition": {
                "acquisition_event_id": ACQUISITION_ID,
                "request_id": REQUEST_ID,
                "source_identity_id": SOURCE_ID,
                "method": "read",
                "started_at": OBSERVED_AT,
                "status": "succeeded",
                "transport": "filesystem",
            },
            "content": {
                "content_identity_id": CONTENT_ID,
                "content_key": self._key({"sha256": digest}, "content"),
                "digest": {"algorithm": "sha256", "encoding": "hex", "value": digest},
                "byte_length": len(data),
                "media_type": "application/json",
            },
            "snapshot": {
                "snapshot_identity_id": SNAPSHOT_ID,
                "snapshot_key": self._key({"acquisition": ACQUISITION_ID, "content": digest}, "snapshot"),
                "acquisition_event_id": ACQUISITION_ID,
                "content_identity_id": CONTENT_ID,
                "captured_at": OBSERVED_AT,
                "snapshot_type": "raw",
            },
            "evidence": {
                "evidence_reference_id": EVIDENCE_ID,
                "source_identity_id": SOURCE_ID,
                "acquisition_event_id": ACQUISITION_ID,
                "snapshot_identity_id": SNAPSHOT_ID,
                "content_identity_id": CONTENT_ID,
                "locator": {"kind": "json_pointer", "value": "/Results/0/Vulnerabilities/0"},
            },
        }

    @staticmethod
    def _key(value, key_type):
        from standalone_evidence_collector.validation import deterministic_hash_key

        return deterministic_hash_key(value, key_type=key_type)

    def _identity_registry(self):
        registry = IdentityRegistry()
        registry.register_subject(
            "target",
            {"reference": "alpine:3.19", "digest": IMAGE_DIGEST},
            display_name="alpine:3.19",
            attributes={"reference": "alpine:3.19", "digest": IMAGE_DIGEST},
            subject_id=TARGET_ID,
        )
        registry.register_subject(
            "component",
            {"purl": PURL, "name": "openssl", "version": "3.1.4"},
            display_name="openssl",
            attributes={"purl": PURL, "name": "openssl", "version": "3.1.4"},
            subject_id=COMPONENT_ID,
        )
        registry.register_candidate(
            "package",
            "openssl",
            identity={"purl": PURL, "name": "openssl", "version": "3.1.4", "ecosystem": "apk"},
            candidate_id=CANDIDATE_ID,
        )
        registry.register_resource(
            "package",
            {"kind": "file_path", "value": "/fixtures/openssl.apk"},
            candidate_id=CANDIDATE_ID,
            identity={"path": "/fixtures/openssl.apk", "candidate_id": CANDIDATE_ID},
            resource_id=RESOURCE_ID,
            media_type="application/vnd.apk",
        )
        return registry

    def _store(self, directory, data, lineage):
        store = EvidenceStore(Path(directory) / "evidence.sqlite3")
        store.put_source(lineage["source"])
        store.put_acquisition(lineage["acquisition"])
        store.put_content(lineage["content"], data)
        store.put_snapshot(lineage["snapshot"])
        store.put_evidence_reference(lineage["evidence"])
        return store

    def _limits(self):
        return {
            "max_tasks": 5,
            "max_candidates": 20,
            "max_candidate_expansions": 20,
            "max_network_requests": 0,
            "max_download_bytes": 0,
            "max_snapshot_bytes": 100_000,
            "max_collection_duration_seconds": 10,
            "max_parallelism": 1,
            "max_provider_timeout_seconds": 1,
            "max_retries_per_task": 0,
        }

    def _task(self, provider_id, predicates, inputs):
        return {
            "task_definition_id": TASK_DEFINITION_IDS[provider_id],
            "name": provider_id,
            "provider_id": provider_id,
            "provider_version": {
                "trivy-import": "0.1.0",
                "trivy-image-binding": "0.1.0",
                "component-identity": "1.0.0",
                "package-context": "0.1.0",
                "candidate-availability": "0.1.0",
            }[provider_id],
            "provider_kind": "scanner" if provider_id in {"trivy-import", "trivy-image-binding"} else "package_manager",
            "requested_predicates": list(predicates),
            "inputs": copy.deepcopy(inputs),
            "read_only": True,
            "timeout_seconds": 1,
        }

    def _request(self, tasks, *, limits=None):
        return {
            "request_id": REQUEST_ID,
            "target": {"identity_kind": "target", "identity_id": TARGET_ID},
            "requested_predicates": sorted({predicate for task in tasks for predicate in task["requested_predicates"]}),
            "read_only": True,
            "limits": limits or self._limits(),
            "task_definitions": tasks,
        }

    def _pipeline(self):
        report = self._report()
        data = canonical_bytes(report)
        lineage = self._lineage(data)
        registry = self._identity_registry()
        with TemporaryDirectory() as directory:
            store = self._store(directory, data, lineage)
            provenance = {
                "source_identity_id": SOURCE_ID,
                "acquisition_event_id": ACQUISITION_ID,
                "snapshot_identity_id": SNAPSHOT_ID,
                "content_identity_id": CONTENT_ID,
                "observed_at": OBSERVED_AT,
                "evidence_reference_ids": [EVIDENCE_ID],
            }
            observation_provenance = {
                key: provenance[key]
                for key in ("source_identity_id", "acquisition_event_id", "snapshot_identity_id", "content_identity_id")
            }
            trivy_spec = trivy_import_specification()
            direct_limits = ResourceLimits.from_mapping(self._limits())
            direct_package = ProviderWorkPackage(
                request_id=REQUEST_ID,
                task_id=DIRECT_TASK_ID,
                attempt_id=DIRECT_ATTEMPT_ID,
                provider_id="trivy-import",
                inputs={
                    "document": report,
                    "provenance": provenance,
                    "source_locators": {"default": {"kind": "json_pointer", "value": "/"}},
                    "input_transport": "fixture",
                },
                requested_predicates=(
                    "target.image.reference",
                    "target.image.digest",
                    "component.name",
                    "component.version",
                    "component.purl",
                    "component.ecosystem",
                    "vulnerability.id",
                    "vulnerability.fixed_version",
                ),
                allowed_operations=trivy_spec.allowed_operations,
                limits=direct_limits,
                timeout_seconds=1,
            )
            direct_context = ProviderContext(
                registry,
                store,
                allowed_operations=trivy_spec.allowed_operations,
                limits=direct_limits,
            )
            imported = trivy_spec.provider.collect(direct_context, direct_package)
            self.assertEqual("COLLECTED", imported.status)
            imported_observations = imported.output.to_record()["observations"]
            image_observations = [
                item for item in imported_observations if item["predicate"].startswith("target.image.")
            ]

            component_record = {
                "component_subject_id": COMPONENT_ID,
                "name": "openssl",
                "version": "3.1.4",
                "purl": PURL,
                "provenance": {**observation_provenance, "locator": {"kind": "json_pointer", "value": "/Results/0/Vulnerabilities/0"}},
                "evidence_reference_ids": [EVIDENCE_ID],
                "observed_at": OBSERVED_AT,
            }
            package_record = {
                "name": "openssl",
                "version": "3.1.4",
                "manager": "apk",
                "provenance": {**observation_provenance, "locator": {"kind": "provider_record", "value": "apk-installed"}},
                "evidence_reference_ids": [EVIDENCE_ID],
                "observed_at": OBSERVED_AT,
            }
            candidate = registry.candidate(CANDIDATE_ID)
            resource = registry.resource(RESOURCE_ID)
            package_context = {
                "candidate_ref": {"candidate_id": CANDIDATE_ID, "candidate_key": candidate["candidate_key"]},
                "resource_ref": {"resource_id": RESOURCE_ID, "resource_key": resource["resource_key"]},
                "provenance": {**observation_provenance, "locator": {"kind": "provider_record", "value": "apk-availability"}},
                "evidence_reference_ids": [EVIDENCE_ID],
                "observed_at": OBSERVED_AT,
            }
            availability = {
                "candidate_ref": {"candidate_id": CANDIDATE_ID, "candidate_key": candidate["candidate_key"]},
                "resource_ref": {"resource_id": RESOURCE_ID, "resource_key": resource["resource_key"]},
                "available_version": "3.1.5",
                "repository": "https://repo.example.invalid/alpine",
                "version_available": True,
                "package_available": True,
            }

            tasks = [
                self._task(
                    "trivy-import",
                    direct_package.requested_predicates,
                    dict(direct_package.inputs),
                ),
                self._task("trivy-image-binding", ("target.image.reference", "target.image.digest"), {"observations": image_observations}),
                self._task(
                    "component-identity",
                    ("component.name", "component.version", "component.purl"),
                    {"components": [component_record], "raw_snapshot_ids": [SNAPSHOT_ID]},
                ),
                self._task(
                    "package-context",
                    ("package.installed_version", "package.manager", "package.repository"),
                    {
                        "provenance": {**observation_provenance, "locator": {"kind": "provider_record", "value": "apk-installed"}},
                        "evidence_reference_ids": [EVIDENCE_ID],
                        "observed_at": OBSERVED_AT,
                        "component_ref": COMPONENT_ID,
                        "candidate_ref": CANDIDATE_ID,
                        "resource_ref": RESOURCE_ID,
                        "package_evidence": [package_record],
                    },
                ),
                self._task(
                    "candidate-availability",
                    (
                        "package.available_version",
                        "package.repository",
                        "repository.version_available",
                        "repository.package_available",
                    ),
                    {"package_context": package_context, "availability": [availability], "resource_usage": {"network_requests": 0, "download_bytes": 0}},
                ),
            ]
            request = self._request(tasks)
            registry_specs = StaticProviderRegistry(
                (
                    trivy_spec,
                    image_binding_specification(),
                    COMPONENT_IDENTITY_PROVIDER_SPEC,
                    PACKAGE_CONTEXT_SPEC,
                    CANDIDATE_AVAILABILITY_SPEC,
                )
            )
            result = Scheduler(registry_specs, registry, store).run(request)
            public_request = copy.deepcopy(request)
            public_request.update(
                {
                    "contract_version": "1.0.0",
                    "requested_at": OBSERVED_AT,
                    "target_reference": {"requested_reference": "alpine:3.19", "expected_image_identity": IMAGE_DIGEST},
                    "scanner": {"result_ref": "file:///tmp/trivy.json", "scanner_id": "trivy", "scanner_version": "0.50.0", "database_identity": "trivy-db-test"},
                    "scope": {"mode": "SINGLE", "finding_selectors": []},
                    "predicate_registry_id": "urn:kalama:standalone-evidence-collector:predicates:initial-slice",
                }
            )
            public_request["task_definitions"] = [
                {key: value for key, value in task.items() if key != "inputs"}
                | {"prerequisites": task.get("prerequisites", [])}
                for task in public_request["task_definitions"]
            ]
            identities = registry.records()
            identities["subjects"].extend(
                [
                    {"subject_id": CANDIDATE_ID, "subject_kind": "candidate", "identity_key": candidate["candidate_key"]},
                    {"subject_id": RESOURCE_ID, "subject_kind": "resource", "identity_key": resource["resource_key"]},
                ]
            )
            bundle = EvidenceBundleAssembler().assemble(
                request=public_request,
                provider_results=result.provider_results,
                identities=identities,
                tasks=result.tasks,
                attempts=result.attempts,
                sources=store.list_sources(),
                acquisitions=store.list_acquisitions(),
                contents=store.list_contents(),
                snapshots=store.list_snapshots(),
                evidence_references=store.list_evidence_references(),
                errors=result.errors,
                warnings=result.warnings,
                created_at=OBSERVED_AT,
            )
            stored_counts = (len(store.list_tasks()), len(store.list_attempts()))
            store.close()
            return bundle, result, stored_counts

    def _assert_frozen_v1_schema(self, bundle):
        schemas = {}
        for path in (Path(__file__).parents[2] / "contracts" / "v1").glob("*.schema.json"):
            schema = json.loads(path.read_text(encoding="utf-8"))
            schemas[schema["$id"]] = schema
        registry = Registry().with_resources(
            (uri, Resource.from_contents(schema)) for uri, schema in schemas.items()
        )
        validator = Draft202012Validator(
            schemas["urn:kalama:standalone-evidence-collector:contracts:v1:evidence-bundle"],
            registry=registry,
            format_checker=FormatChecker(),
        )
        self.assertEqual([], list(validator.iter_errors(bundle)))

    def test_approved_vertical_slice_emits_valid_bundle_and_history(self):
        bundle, result, stored_counts = self._pipeline()

        self.assertEqual(5, len(result.tasks))
        self.assertEqual(5, len(result.attempts))
        self.assertEqual(5, len(bundle["provider_results"]))
        self.assertTrue(all(attempt["fact_publication"] == "ACCEPTED" for attempt in result.attempts))
        self.assertEqual((5, 5), stored_counts)
        self._assert_frozen_v1_schema(bundle)
        self.assertTrue(validate_bundle(bundle), validate_bundle(bundle).issues)
        self.assertEqual(
            {"trivy-import", "trivy-image-binding", "component-identity", "package-context", "candidate-availability"},
            {item["provider_name"] for item in bundle["provider_results"]},
        )
        for observation in bundle["observations"]:
            self.assertEqual(SOURCE_ID, observation["provenance"]["source_identity_id"])
            self.assertEqual(ACQUISITION_ID, observation["provenance"]["acquisition_event_id"])
            self.assertEqual(SNAPSHOT_ID, observation["provenance"]["snapshot_identity_id"])
            self.assertEqual(CONTENT_ID, observation["provenance"]["content_identity_id"])

    def test_partial_results_and_independent_prerequisites_remain_usable(self):
        bundle, result, _stored_counts = self._pipeline()
        package_result = next(item for item in bundle["provider_results"] if item["provider_name"] == "package-context")
        self.assertEqual("PARTIAL", package_result["status"])

        accepted_attempt = next(
            attempt for attempt in result.attempts
            if attempt["provider_result_id"] == package_result["provider_result_id"]
        )
        task_definition_id = TASK_DEFINITION_IDS["package-context"]
        scheduler = Scheduler(StaticProviderRegistry())
        prerequisite_state = {
            "request": {"task_definitions": [{"task_definition_id": task_definition_id}]},
            "tasks": [{"task_definition_id": task_definition_id, "state": "PARTIAL", "attempt_ids": [accepted_attempt["attempt_id"]]}],
            "attempts": [accepted_attempt],
            "facts": [
                {
                    "predicate": "component.version",
                    "subject_ref": COMPONENT_ID,
                    "value": {"value_type": "version", "value": "3.1.4"},
                    "origin_attempt_id": accepted_attempt["attempt_id"],
                }
            ],
            "identities": {"subjects": [{"subject_id": COMPONENT_ID, "subject_kind": "component"}], "resources": [{"resource_id": RESOURCE_ID, "resource_type": "package"}]},
        }
        evaluations = scheduler.evaluate_prerequisites(
            [
                {"kind": "predicate", "predicate": "component.version", "operator": "equals", "expected": {"value_type": "version", "value": "3.1.4"}},
                {"kind": "resource", "resource_id": RESOURCE_ID, "resource_type": "package"},
            ],
            prerequisite_state,
        )
        self.assertEqual(("SATISFIED", "SATISFIED"), tuple(item.status for item in evaluations))

    def test_timeout_and_superseded_attempts_never_publish(self):
        spec = ProviderSpec(
            provider_id="timeout-test",
            provider_version="1.0.0",
            provider_kind="manual",
            provider=_ImmediateProvider(),
            supported_predicates=("test.fact",),
            timeout_seconds=1,
        )
        task_definition = {
            "task_definition_id": "00000000-0000-4000-8000-000000000041",
            "provider_id": "timeout-test",
            "requested_predicates": ["test.fact"],
            "read_only": True,
            "timeout_seconds": 1,
        }
        request = {
            "request_id": REQUEST_ID,
            "target": {"identity_kind": "target", "identity_id": TARGET_ID},
            "read_only": True,
            "limits": {"max_tasks": 1, "max_collection_duration_seconds": 1, "max_parallelism": 1, "max_provider_timeout_seconds": 1, "max_retries_per_task": 0},
            "task_definitions": [task_definition],
        }
        result = Scheduler(
            StaticProviderRegistry((spec,)),
            monotonic=_MonotonicDeadline(),
        ).run(request)
        self.assertEqual("TIMEOUT", result.attempts[0]["state"])
        self.assertEqual("REJECTED", result.attempts[0]["fact_publication"])
        self.assertEqual([], result.provider_results[0]["output"]["observations"])

        superseded = copy.deepcopy(result.attempts[0])
        superseded.update({"attempt_id": "00000000-0000-4000-8000-000000000042", "ordinal": 2, "state": "SUPERSEDED", "fact_publication": "SUPERSEDED", "published": False})
        invalid_bundle = {
            "attempts": [result.attempts[0], superseded],
            "facts": [
                {"predicate": "test.fact", "subject_ref": TARGET_ID, "value": "late", "origin_attempt_id": result.attempts[0]["attempt_id"]},
                {"predicate": "test.fact", "subject_ref": TARGET_ID, "value": "superseded", "origin_attempt_id": superseded["attempt_id"]},
            ],
        }
        validation = validate_timeout_and_superseded_rejection(invalid_bundle)
        self.assertFalse(validation)
        self.assertEqual(2, validation.codes().count("REJECTED_LATE_RESULT"))

    def test_digest_is_stable_and_changed_content_invalidates_stale_bundle(self):
        bundle, _result, _stored_counts = self._pipeline()
        digest = bundle["bundle_digest"]
        reordered = {key: bundle[key] for key in reversed(tuple(bundle))}
        self.assertEqual(digest, with_bundle_digest(reordered)["bundle_digest"])
        changed = copy.deepcopy(bundle)
        changed["contents"][0]["byte_length"] += 1
        self.assertNotEqual(digest, with_bundle_digest(changed)["bundle_digest"])

    def test_resource_and_security_boundaries_block_network_and_embedded_payloads(self):
        specs = (
            trivy_import_specification(),
            image_binding_specification(),
            COMPONENT_IDENTITY_PROVIDER_SPEC,
            PACKAGE_CONTEXT_SPEC,
            CANDIDATE_AVAILABILITY_SPEC,
        )
        for spec in specs:
            self.assertTrue(spec.read_only)
            self.assertNotIn("network", spec.allowed_operations)
            self.assertNotIn("storage.write", spec.allowed_operations)
            self.assertFalse(any(token in spec.provider_id.lower() for token in ("llm", "patch", "exploit")))

        report = self._report()
        report["payload"] = "#!/bin/sh\nexploit"
        data = canonical_bytes(report)
        lineage = self._lineage(data)
        with TemporaryDirectory() as directory:
            registry = self._identity_registry()
            store = self._store(directory, data, lineage)
            limits = ResourceLimits.from_mapping(self._limits())
            package = ProviderWorkPackage(
                request_id=REQUEST_ID,
                task_id=DIRECT_TASK_ID,
                attempt_id=DIRECT_ATTEMPT_ID,
                provider_id="trivy-import",
                inputs={"document": report, "provenance": {"source_identity_id": SOURCE_ID, "acquisition_event_id": ACQUISITION_ID, "snapshot_identity_id": SNAPSHOT_ID, "content_identity_id": CONTENT_ID, "observed_at": OBSERVED_AT, "evidence_reference_ids": [EVIDENCE_ID]}},
                requested_predicates=("component.name",),
                allowed_operations=frozenset(),
                limits=limits,
                timeout_seconds=1,
            )
            with patch.object(socket, "create_connection", side_effect=AssertionError("network access is forbidden")):
                result = trivy_import_specification().provider.collect(
                    ProviderContext(registry, store, allowed_operations=frozenset(), limits=limits),
                    package,
                )
            self.assertEqual("FAILED", result.status)
            self.assertEqual("POLICY_BLOCKED", result.errors[0]["code"])
            self.assertEqual([], result.output.to_record()["observations"])

            limited = copy.deepcopy(report)
            limited["payload"] = None
            result = trivy_import_specification().provider.collect(
                ProviderContext(registry, store, allowed_operations=frozenset(), limits=ResourceLimits.from_mapping(dict(self._limits(), max_candidates=0))),
                ProviderWorkPackage(
                    request_id=REQUEST_ID,
                    task_id=DIRECT_TASK_ID,
                    attempt_id=DIRECT_ATTEMPT_ID,
                    provider_id="trivy-import",
                    inputs={"document": limited, "provenance": {"source_identity_id": SOURCE_ID, "acquisition_event_id": ACQUISITION_ID, "snapshot_identity_id": SNAPSHOT_ID, "content_identity_id": CONTENT_ID, "observed_at": OBSERVED_AT, "evidence_reference_ids": [EVIDENCE_ID]}},
                    requested_predicates=("component.name",),
                    allowed_operations=frozenset(),
                    limits=ResourceLimits.from_mapping(dict(self._limits(), max_candidates=0)),
                    timeout_seconds=1,
                ),
            )
            self.assertEqual("FAILED", result.status)
            self.assertEqual("POLICY_BLOCKED", result.errors[0]["code"])
            store.close()


if __name__ == "__main__":
    unittest.main()
