import unittest

from standalone_evidence_collector.providers import ResourceLimits
from standalone_evidence_collector.service.acquisition_planner import (
    AcquisitionPlanContext,
    AutomaticAcquisitionPlanner,
)
from standalone_evidence_collector.service.collector import _default_registry


def _limits(**overrides):
    values = {
        "max_candidates": 20,
        "max_candidate_expansions": 20,
        "max_network_requests": 2,
        "max_download_bytes": 100_000,
        "max_snapshot_bytes": 100_000,
        "max_collection_duration_seconds": 10,
        "max_parallelism": 2,
        "max_provider_timeout_seconds": 2,
        "max_retries_per_task": 0,
    }
    values.update(overrides)
    return ResourceLimits(**values)


def _report(*, kind="os-pkgs", package="openssl", purl="pkg:deb/debian/openssl@1.0"):
    return {
        "Results": [{
            "Class": kind,
            "Type": "debian" if kind == "os-pkgs" else "jar",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2026-0001",
                "PkgName": package,
                "PkgIdentifier": {"PURL": purl},
            }],
        }],
    }


def _context(report, *, support=None, policy=None, target="example/image:1", request_id="request-1", limits=None):
    return AcquisitionPlanContext(
        request_id=request_id,
        target_image={"reference": target, "digest": "sha256:" + "a" * 64},
        trivy_report=report,
        supporting_evidence=support or {},
        collection_policy=policy or {},
        provider_registry=_default_registry(),
        limits=limits or _limits(),
    )


class AcquisitionPlannerTests(unittest.TestCase):
    def setUp(self):
        self.planner = AutomaticAcquisitionPlanner()

    def test_package_acquisition_references_reach_provider(self):
        record = {"name": "openssl", "component_ref": "component", "candidate_ref": {"candidate_id": "candidate"}, "resource_ref": {"resource_id": "resource"}}
        plan = self.planner.plan(_context(_report(), support={"package_records": [record]}))
        inputs = next(item for item in plan if item["provider_id"] == "package-context")["inputs"]
        self.assertEqual(("component", "candidate", "resource"), tuple(inputs[f"{kind}_ref"] for kind in ("component", "candidate", "resource")))

    def test_b01_os_selects_available_package_tasks_and_reports_missing_sources(self):
        plan = self.planner.plan(_context(
            _report(),
            support={
                "component_records": [{"name": "openssl", "version": "1.0"}],
                "package_records": [{"name": "openssl", "version": "1.0", "manager": "dpkg"}],
                "availability": [{"candidate_ref": "candidate", "resource_ref": "resource", "available_version": "1.1"}],
            },
        ))
        providers = [item["provider_id"] for item in plan]
        self.assertEqual(
            ["trivy-import", "trivy-image-binding", "component-identity", "package-context", "candidate-availability"],
            providers,
        )
        self.assertFalse(any(item["provider_id"] == "maven-registry-metadata" for item in plan))
        self.assertEqual([], [item for item in plan.gaps if item["provider_id"] in {"package-context", "candidate-availability"}])
        self.assertIn("advisory-lookup", {item["provider_id"] for item in plan.gaps})

    def test_b02_and_b03_maven_records_select_registry_graph_and_artifact_tasks(self):
        support = {
            "component_records": [{"name": "log4j-core", "version": "2.14.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}],
            "metadata_records": [{"component_ref": "00000000-0000-4000-8000-000000000001", "repository": {"url": "https://repo1.maven.org/maven2/"}, "versions": ["2.15.0"]}],
            "dependency_records": [{"component": {"name": "log4j-core", "version": "2.14.1"}, "edges": []}],
            "artifact_records": [{"component": {"name": "log4j-core", "version": "2.14.1"}, "path": "log4j-core-2.14.1.jar"}],
        }
        for report in (
            _report(kind="lang-pkgs", package="org.apache.logging.log4j:log4j-core", purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"),
            _report(kind="lang-pkgs", package="org.apache.struts:struts2-core", purl="pkg:maven/org.apache.struts/struts2-core@2.3.30"),
        ):
            plan = self.planner.plan(_context(report, support=support))
            providers = {item["provider_id"] for item in plan}
            self.assertTrue({"maven-registry-metadata", "dependency-graph", "artifact-inspection"} <= providers)
            self.assertEqual([], [gap for gap in plan.gaps if gap["provider_id"] in {"maven-registry-metadata", "dependency-graph", "artifact-inspection"}])

    def test_application_dependency_declarations_select_build_context_without_cached_poms(self):
        declaration = {"ecosystem": "maven", "name": "org.example:app", "version": "1.0", "location": "app/pom.xml"}
        plan = self.planner.plan(_context(
            _report(kind="lang-pkgs", package="org.example:app", purl="pkg:maven/org.example/app@1.0"),
            support={
                "build_context": {"dependency_declaration_records": [declaration]},
                "artifact_records": [{"pom_metadata": {"artifactId": "cached"}, "path": ".m2/repository/cached.pom"}],
            },
        ))
        build_task = next(item for item in plan if item["provider_id"] == "build-context")
        self.assertEqual({"dependency_declaration_records": [declaration]}, build_task["inputs"])
        self.assertNotIn("artifact_records", build_task["inputs"])

    def test_dependency_records_declarations_bridge_to_build_context(self):
        declaration = {
            "dependency_ref": "dependency-1",
            "name": "org.example:app",
            "declaration_source": {"kind": "maven-pom", "path": "app/pom.xml"},
            "provenance": {"source_identity_id": "source", "locator": {"kind": "file_path", "value": "/workspace/app/pom.xml"}},
            "evidence_reference_ids": ["evidence"],
            "observed_at": "2026-12-06T00:00:01Z",
            "constraint": "1.0",
        }
        plan = self.planner.plan(_context(
            _report(kind="lang-pkgs", package="org.example:app", purl="pkg:maven/org.example/app@1.0"),
            support={
                "dependency_records": {
                    "declarations": [declaration],
                    "resolutions": [{"pom_metadata": {"artifactId": "cached"}}],
                },
            },
        ))
        build_task = next(item for item in plan if item["provider_id"] == "build-context")
        self.assertEqual("app/pom.xml", build_task["inputs"]["dependency_declaration_records"][0]["location"])
        self.assertEqual("maven", build_task["inputs"]["dependency_declaration_records"][0]["ecosystem"])
        self.assertNotIn("constraint", build_task["inputs"]["dependency_declaration_records"][0])
        self.assertNotIn("resolutions", build_task["inputs"])

    def test_build_context_aggregates_dockerfile_and_dependency_declarations(self):
        declaration = {"ecosystem": "maven", "name": "org.example:app", "location": "app/pom.xml"}
        plan = self.planner.plan(_context(
            _report(kind="lang-pkgs", package="org.example:app", purl="pkg:maven/org.example/app@1.0"),
            support={
                "build_context": {
                    "dockerfile_records": [{"path": "Dockerfile"}],
                    "dependency_declaration_records": [declaration],
                },
            },
        ))
        build_task = next(item for item in plan if item["provider_id"] == "build-context")
        self.assertEqual([{"path": "Dockerfile"}], build_task["inputs"]["dockerfile_records"])
        self.assertEqual([declaration], build_task["inputs"]["dependency_declaration_records"])

    def test_non_hardcoded_target_is_used_only_as_planning_input(self):
        plan = self.planner.plan(_context(_report(), target="customer/private:42", request_id="request-x"))
        image_task = next(item for item in plan if item["provider_id"] == "trivy-image-binding")
        self.assertEqual("customer/private:42", image_task["inputs"]["target_image"]["reference"])
        self.assertNotIn("strategy", plan.to_record())
        self.assertNotIn("remediation_strategy", plan.to_record())

    def test_no_sources_emits_gaps_without_fabricating_tasks(self):
        plan = self.planner.plan(_context(_report()))
        providers = {item["provider_id"] for item in plan}
        self.assertEqual({"trivy-import", "trivy-image-binding"}, providers)
        self.assertEqual({"component-identity", "package-context", "candidate-availability", "advisory-lookup"}, {
            item["provider_id"] for item in plan.gaps
        })
        self.assertTrue(all(item["decision"] == "UNAVAILABLE" for item in plan.gaps))

    def test_policy_restrictions_and_max_tasks_are_explicit(self):
        plan = self.planner.plan(_context(
            _report(),
            support={"package_records": [{"name": "openssl", "version": "1.0"}]},
            policy={"disabled_providers": ["trivy-image-binding"], "max_tasks": 1},
        ))
        self.assertEqual(["trivy-import"], [item["provider_id"] for item in plan])
        decisions = {(item["provider_id"], item["decision"]) for item in plan.decisions}
        self.assertIn(("trivy-image-binding", "POLICY_BLOCKED"), decisions)
        self.assertIn(("package-context", "LIMIT_EXCEEDED"), decisions)

    def test_deterministic_output_is_independent_of_mapping_order(self):
        support = {"package_records": [{"version": "1.0", "name": "openssl", "manager": "dpkg"}]}
        left = self.planner.plan(_context(_report(), support=support, request_id="same"))
        right_support = {"package_records": [dict(reversed(list(support["package_records"][0].items())))]}
        right = self.planner.plan(_context(_report(), support=right_support, request_id="same"))
        self.assertEqual(left.to_record(), right.to_record())

    def test_limits_reject_oversized_source_without_truncation(self):
        records = [{"name": "openssl", "version": str(index)} for index in range(3)]
        plan = self.planner.plan(_context(_report(), support={"package_records": records}, limits=_limits(max_candidates=2, max_candidate_expansions=2)))
        self.assertNotIn("package-context", {item["provider_id"] for item in plan})
        gap = next(item for item in plan.gaps if item["provider_id"] == "package-context")
        self.assertEqual("LIMIT_EXCEEDED", gap["decision"])
        self.assertEqual(3, len(records))

    def test_explicit_task_definitions_are_preserved(self):
        explicit = [{"task_definition_id": "00000000-0000-4000-8000-000000000010", "provider_id": "custom", "read_only": True}]
        plan = self.planner.plan(_context(_report(), policy={"task_definitions": explicit}))
        self.assertEqual(explicit, list(plan))
        self.assertEqual("EXPLICIT_TASK_DEFINITIONS", plan.decisions[0]["decision"])

    def test_trivy_policy_block_returns_gap_without_downstream_prerequisite_crash(self):
        plan = self.planner.plan(_context(
            _report(),
            policy={"enabled_providers": ["component-identity"]},
        ))
        self.assertEqual([], list(plan))
        self.assertEqual("POLICY_BLOCKED", plan.gaps[0]["decision"])
        self.assertEqual("trivy-import", plan.gaps[0]["provider_id"])


if __name__ == "__main__":
    unittest.main()
