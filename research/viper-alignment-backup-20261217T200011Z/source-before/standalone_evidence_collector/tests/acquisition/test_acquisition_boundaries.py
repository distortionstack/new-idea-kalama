"""Verify provider acquisition boundaries without changing provider code.

These tests intentionally classify external acquisition as AVAILABLE,
UNAVAILABLE, or BLOCKED.  Fixture-backed processing is tested separately and
must never be interpreted as Docker, registry, filesystem, or runtime
acquisition.
"""

from __future__ import annotations

import ast
import json
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from standalone_evidence_collector.providers import (
    ProviderContext,
    ProviderWorkPackage,
    ResourceLimitExceededError,
    ResourceLimits,
    run_provider,
)
from standalone_evidence_collector.providers.adapters.advisory_lookup import ADVISORY_LOOKUP_SPEC
from standalone_evidence_collector.providers.adapters.artifact_inspection import ARTIFACT_INSPECTION_SPEC
from standalone_evidence_collector.providers.adapters.build_context import BUILD_CONTEXT_PROVIDER_SPEC
from standalone_evidence_collector.providers.adapters.candidate_availability import PROVIDER_SPEC as CANDIDATE_AVAILABILITY_SPEC
from standalone_evidence_collector.providers.adapters.component_identity import PROVIDER_SPEC as COMPONENT_IDENTITY_SPEC
from standalone_evidence_collector.providers.adapters.dependency_graph import DEPENDENCY_GRAPH_PROVIDER
from standalone_evidence_collector.providers.adapters.image_binding import image_binding_specification
from standalone_evidence_collector.providers.adapters.maven_registry_metadata import MAVEN_REGISTRY_METADATA_SPEC
from standalone_evidence_collector.providers.adapters.package_context import PACKAGE_CONTEXT_SPEC
from standalone_evidence_collector.providers.adapters.runtime_observation import PROVIDER_SPEC as RUNTIME_OBSERVATION_SPEC
from standalone_evidence_collector.providers.adapters.trivy_import import create_provider_spec as create_trivy_spec


ROOT = Path(__file__).resolve().parents[2]
IDS = {
    "request": "00000000-0000-4000-8000-000000000101",
    "task": "00000000-0000-4000-8000-000000000102",
    "attempt": "00000000-0000-4000-8000-000000000103",
    "source": "00000000-0000-4000-8000-000000000104",
    "acquisition": "00000000-0000-4000-8000-000000000105",
    "snapshot": "00000000-0000-4000-8000-000000000106",
    "content": "00000000-0000-4000-8000-000000000107",
    "evidence": "00000000-0000-4000-8000-000000000108",
    "dependency": "00000000-0000-4000-8000-000000000109",
}


def _limits(**changes: int) -> ResourceLimits:
    values = {
        "max_candidates": 50,
        "max_candidate_expansions": 50,
        "max_network_requests": 0,
        "max_download_bytes": 0,
        "max_snapshot_bytes": 2_000_000,
        "max_collection_duration_seconds": 5,
        "max_parallelism": 1,
        "max_provider_timeout_seconds": 5,
    }
    values.update(changes)
    return ResourceLimits(**values)


def _provenance(locator: str = "preserved/acquisition-record") -> dict[str, object]:
    return {
        "source_identity_id": IDS["source"],
        "acquisition_event_id": IDS["acquisition"],
        "snapshot_identity_id": IDS["snapshot"],
        "content_identity_id": IDS["content"],
        "locator": {"kind": "file_path", "value": locator},
    }


def _package(provider_id: str, inputs: dict[str, object], predicates: tuple[str, ...], *, limits: ResourceLimits | None = None) -> ProviderWorkPackage:
    return ProviderWorkPackage(
        request_id=IDS["request"],
        task_id=IDS["task"],
        attempt_id=IDS["attempt"],
        provider_id=provider_id,
        inputs=inputs,
        requested_predicates=predicates,
        limits=limits or _limits(),
        timeout_seconds=1,
    )


def _attempt() -> dict[str, str]:
    return {
        "task_id": IDS["task"],
        "attempt_id": IDS["attempt"],
        "state": "COLLECTED",
        "fact_publication": "ACCEPTED",
    }


def _context(limits: ResourceLimits) -> ProviderContext:
    return ProviderContext(object(), object(), allowed_operations=set(), limits=limits)


class AcquisitionBoundaryTests(unittest.TestCase):
    def test_registered_providers_are_read_only_and_do_not_advertise_external_acquisition(self):
        specs = [
            create_trivy_spec(),
            image_binding_specification(),
            COMPONENT_IDENTITY_SPEC,
            PACKAGE_CONTEXT_SPEC,
            CANDIDATE_AVAILABILITY_SPEC,
            ADVISORY_LOOKUP_SPEC,
            ARTIFACT_INSPECTION_SPEC,
            BUILD_CONTEXT_PROVIDER_SPEC,
            DEPENDENCY_GRAPH_PROVIDER,
            MAVEN_REGISTRY_METADATA_SPEC,
            RUNTIME_OBSERVATION_SPEC,
        ]
        for spec in specs:
            with self.subTest(provider=spec.provider_id):
                self.assertTrue(spec.read_only)
                self.assertNotIn("network", spec.allowed_operations)
                self.assertNotIn("docker", spec.allowed_operations)
                self.assertNotIn("filesystem.write", spec.allowed_operations)
                self.assertNotIn("storage.write", spec.allowed_operations)

    def test_adapter_modules_have_no_process_network_or_docker_acquisition_imports(self):
        forbidden = {"docker", "requests", "httpx", "urllib", "subprocess", "socket"}
        adapter_root = ROOT / "providers" / "adapters"
        for path in sorted(adapter_root.glob("*/*.py")):
            if path.name == "__init__.py":
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name.split(".", 1)[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".", 1)[0])
            self.assertTrue(
                forbidden.isdisjoint(imported),
                f"{path} imports an external acquisition primitive: {sorted(forbidden & imported)}",
            )

    def test_trivy_is_supplied_document_processing_not_file_or_trivy_acquisition(self):
        document = json.loads(
            (ROOT / "tests" / "providers" / "adapters" / "trivy_import" / "fixtures" / "valid.json").read_text(encoding="utf-8")
        )
        spec = create_trivy_spec()
        package = _package(
            spec.provider_id,
            {
                "document": document,
                "provenance": {**_provenance("preserved/trivy.json"), "observed_at": "2026-12-06T00:00:01Z", "evidence_reference_ids": [IDS["evidence"]]},
            },
            ("target.image.reference", "target.image.digest", "component.name", "vulnerability.id"),
        )
        with patch("builtins.open", side_effect=AssertionError("provider opened a path")), patch(
            "subprocess.run", side_effect=AssertionError("provider executed a process")
        ), patch("socket.socket", side_effect=AssertionError("provider opened a socket")):
            result = run_provider(spec, _context(package.limits), package, attempt=_attempt())
        self.assertEqual("COLLECTED", result["status"])
        self.assertEqual(
            {"algorithm": "sha256", "encoding": "hex", "value": "0123456789abcdef" * 4},
            next(item["value"]["value"] for item in result["output"]["observations"] if item["predicate"] == "target.image.digest"),
        )

    def test_artifact_inspection_accepts_supplied_bytes_and_blocks_remote_transport(self):
        fixture = json.loads(
            (ROOT / "tests" / "providers" / "adapters" / "artifact_inspection" / "fixtures" / "b03_jar_manifest.json").read_text(encoding="utf-8")
        )
        local = dict(
            fixture,
            artifact_bytes=b"preserved B03 bytes",
            provenance={**_provenance(fixture["local_path"]), "observed_at": "2026-12-06T00:00:01Z"},
            evidence_reference_ids=[IDS["evidence"]],
        )
        package = _package(
            ARTIFACT_INSPECTION_SPEC.provider_id,
            {"artifacts": [local]},
            ("artifact.digest", "component.name", "component.version"),
        )
        result = run_provider(ARTIFACT_INSPECTION_SPEC, _context(package.limits), package, attempt=_attempt())
        self.assertEqual("COLLECTED", result["status"])
        self.assertEqual("PASSED", result["collection_metadata"]["local_content_hash_status"])
        self.assertFalse(result["collection_metadata"]["records"][0]["network_accessed"])

        remote = _package(
            ARTIFACT_INSPECTION_SPEC.provider_id,
            {"input_transport": "remote", "artifacts": [local]},
            ("artifact.digest",),
        )
        blocked = run_provider(ARTIFACT_INSPECTION_SPEC, _context(remote.limits), remote, attempt=_attempt())
        self.assertEqual("FAILED", blocked["status"])
        self.assertEqual("POLICY_BLOCKED", blocked["errors"][0]["code"])

    def test_maven_registry_and_advisory_are_caller_supplied_and_unknown_is_preserved(self):
        maven = _package(
            MAVEN_REGISTRY_METADATA_SPEC.provider_id,
            {"metadata_records": [], "resource_usage": {"network_requests": 0, "download_bytes": 0}},
            ("package.available_version", "repository.version_available"),
        )
        maven_result = MAVEN_REGISTRY_METADATA_SPEC.provider.collect(_context(maven.limits), maven).to_record()
        self.assertEqual("FAILED", maven_result["status"])
        self.assertEqual([], maven_result["output"]["observations"])

        advisory = _package(
            ADVISORY_LOOKUP_SPEC.provider_id,
            {"advisories": [], "requested_vulnerabilities": ["CVE-TEST-UNKNOWN"]},
            ("vulnerability.id", "vulnerability.fixed_version"),
        )
        advisory_result = run_provider(ADVISORY_LOOKUP_SPEC, _context(advisory.limits), advisory, attempt=_attempt())
        self.assertEqual("PARTIAL", advisory_result["status"])
        self.assertEqual("UNKNOWN", advisory_result["collection_metadata"]["applicability_status"])
        self.assertEqual([], advisory_result["output"]["observations"])
        self.assertTrue(any(item["code"] == "UNKNOWN_VALUE" for item in advisory_result["warnings"]))

        with self.assertRaises(ResourceLimitExceededError):
            network_claim = _package(
                MAVEN_REGISTRY_METADATA_SPEC.provider_id,
                {"metadata_records": [], "resource_usage": {"network_requests": 1}},
                ("package.available_version",),
            )
            MAVEN_REGISTRY_METADATA_SPEC.provider.collect(_context(network_claim.limits), network_claim)

    def test_dependency_build_and_runtime_use_declared_records_without_execution(self):
        dependency = _package(
            DEPENDENCY_GRAPH_PROVIDER.provider_id,
            {
                "declarations": [{
                    "dependency_ref": IDS["dependency"],
                    "name": "org.apache.struts:struts2-core",
                    "constraint": "2.3.30",
                    "declaration_source": {"kind": "pom", "path": "pom.xml"},
                    "provenance": _provenance("preserved/pom.xml"),
                    "evidence_reference_ids": [IDS["evidence"]],
                    "observed_at": "2026-12-06T00:00:01Z",
                }],
                "resolutions": [],
            },
            ("dependency.name", "dependency.version", "dependency.constraint"),
        )
        dependency_result = run_provider(DEPENDENCY_GRAPH_PROVIDER, _context(dependency.limits), dependency, attempt=_attempt())
        self.assertEqual("PARTIAL", dependency_result["status"])
        self.assertTrue(any(item["code"] == "UNKNOWN_VALUE" for item in dependency_result["warnings"]))

        build_input = {
            "dockerfile_records": [{"path": "Dockerfile", "provenance": _provenance("preserved/Dockerfile"), "evidence_reference_ids": [IDS["evidence"]], "observed_at": "2026-12-06T00:00:01Z"}],
        }
        build_package = _package(BUILD_CONTEXT_PROVIDER_SPEC.provider_id, build_input, ("dockerfile.path",))
        build_result = run_provider(BUILD_CONTEXT_PROVIDER_SPEC, _context(build_package.limits), build_package, attempt=_attempt())
        self.assertEqual("COLLECTED", build_result["status"])
        self.assertFalse(build_result["collection_metadata"]["execution_performed"])

        runtime_input = {
            "runtime_process_records": [{
                "name": "java",
                "pid": 10,
                "command_line": "java -jar app.jar",
                "provenance": _provenance("preserved/runtime.json"),
                "evidence_reference_ids": [IDS["evidence"]],
                "observed_at": "2026-12-06T00:00:01Z",
            }]
        }
        runtime_package = _package(RUNTIME_OBSERVATION_SPEC.provider_id, runtime_input, ("runtime.process",))
        runtime_result = run_provider(RUNTIME_OBSERVATION_SPEC, _context(runtime_package.limits), runtime_package, attempt=_attempt())
        self.assertEqual("COLLECTED", runtime_result["status"])
        self.assertFalse(runtime_result["collection_metadata"]["execution_performed"])

    def test_docker_read_only_capability_is_classified_without_changing_permissions(self):
        if shutil.which("docker") is None:
            self.skipTest("docker executable is unavailable; acquisition is BLOCKED")
        result = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if result.returncode == 0:
            self.assertRegex(result.stdout.strip(), r".+")
        else:
            combined = f"{result.stdout}\n{result.stderr}".casefold()
            self.assertTrue(
                "permission denied" in combined or "cannot connect" in combined or "is the docker daemon running" in combined,
                result.stderr,
            )


if __name__ == "__main__":
    unittest.main()
