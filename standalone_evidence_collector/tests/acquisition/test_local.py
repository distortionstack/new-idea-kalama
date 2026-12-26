from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from standalone_evidence_collector.acquisition.local import (
    LocalContextPolicy,
    acquire_local_context,
)
from standalone_evidence_collector.providers.adapters.build_context.adapter import BuildContextAdapter, SUPPORTED_PREDICATES as BUILD_PREDICATES
from standalone_evidence_collector.providers.adapters.dependency_graph.provider import DependencyGraphAdapter, DEPENDENCY_GRAPH_SUPPORTED_PREDICATES
from standalone_evidence_collector.providers.adapters.runtime_observation.adapter import RuntimeObservationAdapter, SUPPORTED_PREDICATES as RUNTIME_PREDICATES
from standalone_evidence_collector.providers.models import ProviderWorkPackage, ResourceLimits


ROOT = Path(__file__).resolve().parents[3]
B03_ROOTFS = ROOT / "didn't use" / "download" / "struts2-rootfs"


class LocalContextAcquisitionTests(unittest.TestCase):
    def _policy(self, root: Path, **overrides: int) -> LocalContextPolicy:
        values = {
            "allowed_roots": (str(root),),
            "max_file_bytes": 2 * 1024 * 1024,
            "max_total_bytes": 16 * 1024 * 1024,
            "max_files": 128,
            "max_scan_entries": 50_000,
            "max_records": 512,
        }
        values.update(overrides)
        return LocalContextPolicy(**values)

    def test_b03_rootfs_pom_returns_dependency_graph_and_source_locator(self):
        if not B03_ROOTFS.is_dir():
            self.skipTest("preserved B03 rootfs is unavailable")

        result = acquire_local_context(
            [B03_ROOTFS],
            policy=self._policy(B03_ROOTFS),
            observed_at="2026-12-06T00:00:00Z",
        )

        self.assertIn(result.status, {"COLLECTED", "PARTIAL"})
        declarations = result.to_mapping()["provider_inputs"]["dependency_graph"]["declarations"]
        struts = next(item for item in declarations if item["name"] == "org.apache.struts:struts2-core")
        self.assertEqual("2.3.30", struts["constraint"])
        self.assertTrue(struts["provenance"]["locator"]["value"].endswith("/usr/src/pom.xml"))
        self.assertEqual("maven", result.to_mapping()["provider_inputs"]["build_context"]["dependency_declaration_records"][0]["ecosystem"])
        self.assertTrue(all(item["provenance"]["locator"]["kind"] == "file_path" for item in declarations))

    def test_build_package_and_runtime_records_are_provider_shaped(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "etc").mkdir()
            (root / "var/lib/dpkg").mkdir(parents=True)
            (root / "usr/lib/jvm/test").mkdir(parents=True)
            (root / "Dockerfile").write_text("FROM debian:9@sha256:" + "a" * 64 + " AS base\nRUN echo safe\n", encoding="utf-8")
            (root / "pom.xml").write_text(
                "<project><dependencies><dependency><groupId>org.example</groupId>"
                "<artifactId>demo</artifactId><version>1.0.0</version></dependency>"
                "</dependencies></project>",
                encoding="utf-8",
            )
            (root / "var/lib/dpkg/status").write_text(
                "Package: demo\nStatus: install ok installed\nVersion: 1.0\n\n",
                encoding="utf-8",
            )
            (root / "etc/os-release").write_text('ID=debian\nVERSION_ID="9"\n', encoding="utf-8")
            (root / "usr/lib/jvm/test/release").write_text('JAVA_VERSION="17.0.1"\n', encoding="utf-8")

            result = acquire_local_context(
                [root],
                policy=self._policy(root),
                observed_at="2026-12-06T00:00:00Z",
            )
            mapping = result.to_mapping()

        self.assertIn(result.status, {"COLLECTED", "PARTIAL"})
        build = mapping["provider_inputs"]["build_context"]
        self.assertEqual(["Dockerfile"], [item["path"] for item in build["dockerfile_records"]])
        self.assertEqual("debian:9", build["base_image_lineage_records"][0]["image_reference"])
        self.assertEqual("dpkg", mapping["provider_inputs"]["package_context"]["package_evidence"][0]["manager"])
        runtime = mapping["provider_inputs"]["runtime_observation"]["runtime_identity_records"]
        self.assertTrue(any(item["runtime_name"] == "java" for item in runtime))
        self.assertTrue(all(item["provenance"]["locator"]["kind"] == "file_path" for item in runtime))

    def test_root_outside_allowlist_is_blocked(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            allowed = base / "allowed"
            outside = base / "outside"
            allowed.mkdir()
            outside.mkdir()
            result = acquire_local_context(
                [allowed / ".." / "outside"],
                policy=self._policy(allowed),
            )

        self.assertEqual("BLOCKED", result.status)
        self.assertEqual("POLICY_BLOCKED", result.to_mapping()["errors"][0]["code"])

    def test_oversized_source_is_blocked_before_parsing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pom.xml").write_bytes(b"<project>" + b"x" * 128)
            result = acquire_local_context(
                [root],
                policy=self._policy(root, max_file_bytes=32),
            )

        self.assertEqual("BLOCKED", result.status)
        self.assertIn("max_file_bytes", result.to_mapping()["errors"][0]["message"])

    def test_missing_allowlisted_root_is_explicit_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "missing"
            result = acquire_local_context([root], policy=self._policy(root))

        self.assertEqual("UNKNOWN", result.status)
        self.assertTrue(any(item["status"] == "UNKNOWN" for item in result.to_mapping()["gaps"]))
        self.assertEqual(0, result.to_mapping()["resource_usage"]["files_read"])

    def test_output_order_and_ids_are_deterministic(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "b").mkdir()
            (root / "a").mkdir()
            for folder, name in ((root / "b", "b.xml"), (root / "a", "a.xml")):
                (folder / "pom.xml").write_text(
                    f"<project><dependencies><dependency><groupId>org.example</groupId>"
                    f"<artifactId>{name}</artifactId><version>1</version></dependency></dependencies></project>",
                    encoding="utf-8",
                )
            policy = self._policy(root)
            first = acquire_local_context([root], policy=policy, observed_at="2026-12-06T00:00:00Z").to_mapping()
            second = acquire_local_context([root], policy=policy, observed_at="2026-12-06T00:00:00Z").to_mapping()

        self.assertEqual(first, second)
        paths = [item["provenance"]["locator"]["value"] for item in first["provider_inputs"]["dependency_graph"]["declarations"]]
        self.assertEqual(sorted(paths), paths)

    def test_records_are_accepted_by_existing_provider_adapters(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "Dockerfile").write_text("FROM debian:9\nRUN echo safe\n", encoding="utf-8")
            (root / "pom.xml").write_text(
                "<project><dependencies><dependency><groupId>org.example</groupId>"
                "<artifactId>demo</artifactId><version>1.0.0</version></dependency></dependencies></project>",
                encoding="utf-8",
            )
            result = acquire_local_context([root], policy=self._policy(root), observed_at="2026-12-06T00:00:00Z")
            mapping = result.to_mapping()["provider_inputs"]

        ids = {
            "request_id": "00000000-0000-4000-8000-000000000101",
            "task_id": "00000000-0000-4000-8000-000000000102",
            "attempt_id": "00000000-0000-4000-8000-000000000103",
        }
        limits = ResourceLimits(
            max_candidates=100,
            max_candidate_expansions=100,
            max_snapshot_bytes=2_000_000,
            max_collection_duration_seconds=5,
            max_parallelism=1,
            max_provider_timeout_seconds=5,
        )
        build = BuildContextAdapter().adapt(
            mapping["build_context"],
            requested_predicates=BUILD_PREDICATES,
            task_id=ids["task_id"],
            attempt_id=ids["attempt_id"],
            limits=limits,
        )
        runtime = RuntimeObservationAdapter().adapt(
            mapping["runtime_observation"],
            requested_predicates=RUNTIME_PREDICATES,
            task_id=ids["task_id"],
            attempt_id=ids["attempt_id"],
            limits=limits,
        )

        class _Context:
            def consume(self, _resource: str, _amount: int = 1) -> None:
                return None

        package = ProviderWorkPackage(
            **ids,
            provider_id="dependency-graph",
            inputs=mapping["dependency_graph"],
            requested_predicates=DEPENDENCY_GRAPH_SUPPORTED_PREDICATES,
            limits=limits,
        )
        graph = DependencyGraphAdapter().collect(_Context(), package)
        self.assertTrue(build.observations)
        self.assertTrue(runtime.observations or not mapping["runtime_observation"]["runtime_identity_records"])
        self.assertIn(graph.status, {"COLLECTED", "PARTIAL"})


if __name__ == "__main__":
    unittest.main()
