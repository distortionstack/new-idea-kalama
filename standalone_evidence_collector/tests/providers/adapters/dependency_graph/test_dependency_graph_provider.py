import unittest
from uuid import UUID

from standalone_evidence_collector.providers import (
    ProviderContext,
    ProviderWorkPackage,
    ResourceLimitExceededError,
    ResourceLimits,
    run_provider,
)
from standalone_evidence_collector.providers.adapters.dependency_graph import (
    DEPENDENCY_GRAPH_PROVIDER,
    DEPENDENCY_GRAPH_SUPPORTED_PREDICATES,
    DependencyGraphInputError,
)


REQUEST_ID = "00000000-0000-4000-8000-000000000001"
TASK_ID = "00000000-0000-4000-8000-000000000012"
ATTEMPT_ID = "00000000-0000-4000-8000-000000000013"
SOURCE_ID = "00000000-0000-4000-8000-000000000006"
ACQUISITION_ID = "00000000-0000-4000-8000-000000000007"
SNAPSHOT_ID = "00000000-0000-4000-8000-000000000009"
CONTENT_ID = "00000000-0000-4000-8000-000000000008"
EVIDENCE_ID = "00000000-0000-4000-8000-000000000010"
ROOT_COMPONENT_ID = "00000000-0000-4000-8000-000000000020"
STRUTS_DEPENDENCY_ID = "00000000-0000-4000-8000-000000000021"
XWORK_DEPENDENCY_ID = "00000000-0000-4000-8000-000000000022"


class EmptyStorage:
    pass


class DependencyGraphProviderTests(unittest.TestCase):
    def _provenance(self, locator="B02/pom.xml"):
        return {
            "source_identity_id": SOURCE_ID,
            "acquisition_event_id": ACQUISITION_ID,
            "snapshot_identity_id": SNAPSHOT_ID,
            "content_identity_id": CONTENT_ID,
            "locator": {"kind": "file_path", "value": locator},
        }

    def _context(self, *, max_candidates=20, max_expansions=20):
        limits = ResourceLimits(
            max_candidates=max_candidates,
            max_candidate_expansions=max_expansions,
            max_provider_timeout_seconds=1,
        )
        return ProviderContext(
            object(),
            EmptyStorage(),
            allowed_operations=frozenset(),
            limits=limits,
        )

    def _work_package(self, inputs, predicates=DEPENDENCY_GRAPH_SUPPORTED_PREDICATES, **limits):
        resource_limits = ResourceLimits(
            max_candidates=limits.get("max_candidates", 20),
            max_candidate_expansions=limits.get("max_expansions", 20),
            max_provider_timeout_seconds=1,
        )
        return ProviderWorkPackage(
            request_id=REQUEST_ID,
            task_id=TASK_ID,
            attempt_id=ATTEMPT_ID,
            provider_id=DEPENDENCY_GRAPH_PROVIDER.provider_id,
            inputs=inputs,
            requested_predicates=tuple(predicates),
            allowed_operations=frozenset(),
            limits=resource_limits,
            timeout_seconds=1,
        )

    def _attempt(self):
        return {
            "attempt_id": ATTEMPT_ID,
            "task_id": TASK_ID,
            "state": "COLLECTED",
            "fact_publication": "ACCEPTED",
        }

    def _local_b02_b03_records(self):
        provenance = self._provenance()
        return {
            "ecosystem": "maven",
            "provenance": provenance,
            "evidence_reference_ids": [EVIDENCE_ID],
            "observed_at": "2026-12-06T00:00:01Z",
            "components": [
                {
                    "component_ref": ROOT_COMPONENT_ID,
                    "name": "B02",
                    "version": "1.0.0",
                    "location": "B02/pom.xml",
                    "ecosystem": "maven",
                    "component_source": {"kind": "local_maven_record", "path": "B02/pom.xml"},
                }
            ],
            "declarations": [
                {
                    "dependency_ref": STRUTS_DEPENDENCY_ID,
                    "name": "org.apache.struts:struts2-core",
                    "constraint": "[2.3.30,2.3.31)",
                    "declaration_source": {
                        "kind": "pom",
                        "path": "B02/pom.xml",
                        "record": "dependency",
                    },
                },
                {
                    "dependency_ref": XWORK_DEPENDENCY_ID,
                    "name": "com.opensymphony:xwork-core",
                    "constraint": "2.3.30",
                    "declaration_source": {
                        "kind": "pom",
                        "path": "B03/pom.xml",
                        "record": "dependency",
                    },
                },
            ],
            "resolutions": [
                {
                    "dependency_ref": STRUTS_DEPENDENCY_ID,
                    "version": "2.3.30",
                    "resolution_source": {
                        "kind": "maven_dependency_tree",
                        "path": "B02/dependency-tree.txt",
                    },
                },
                {
                    "dependency_ref": XWORK_DEPENDENCY_ID,
                    "version": "2.3.30",
                    "resolution_source": {
                        "kind": "maven_dependency_tree",
                        "path": "B02/dependency-tree.txt",
                    },
                },
            ],
            "installation_origins": [
                {
                    "dependency_ref": STRUTS_DEPENDENCY_ID,
                    "installation_origin": {"kind": "m2_repository", "path": "~/.m2/repository"},
                },
                {
                    "dependency_ref": XWORK_DEPENDENCY_ID,
                    "installation_origin": {"kind": "m2_repository", "path": "~/.m2/repository"},
                },
            ],
            "edges": [
                {
                    "from_ref": ROOT_COMPONENT_ID,
                    "to_ref": STRUTS_DEPENDENCY_ID,
                    "relationship": "direct",
                    "declared_dependency_ref": STRUTS_DEPENDENCY_ID,
                    "resolved_dependency_ref": STRUTS_DEPENDENCY_ID,
                    "declaration_source": {"path": "B02/pom.xml"},
                    "resolution_source": {"path": "B02/dependency-tree.txt"},
                    "installation_origin": {"path": "~/.m2/repository"},
                },
                {
                    "from_ref": STRUTS_DEPENDENCY_ID,
                    "to_ref": XWORK_DEPENDENCY_ID,
                    "relationship": "transitive",
                    "declared_dependency_ref": XWORK_DEPENDENCY_ID,
                    "resolved_dependency_ref": XWORK_DEPENDENCY_ID,
                    "declaration_source": {"path": "B03/pom.xml"},
                    "resolution_source": {"path": "B02/dependency-tree.txt"},
                    "installation_origin": {"path": "~/.m2/repository"},
                },
            ],
        }

    def test_local_b02_b03_records_preserve_separate_sources_and_edges(self):
        work = self._work_package(self._local_b02_b03_records())
        result = run_provider(
            DEPENDENCY_GRAPH_PROVIDER,
            self._context(),
            work,
            attempt=self._attempt(),
        )

        self.assertEqual("COLLECTED", result["status"])
        self.assertEqual(set(DEPENDENCY_GRAPH_SUPPORTED_PREDICATES), {item["predicate"] for item in result["output"]["observations"]})
        graph_values = [
            item["value"]["value"]
            for item in result["output"]["observations"]
            if item["predicate"] == "dependency.graph"
        ]
        self.assertEqual(["direct", "transitive"], [item["relationship"] for item in graph_values])
        self.assertEqual({STRUTS_DEPENDENCY_ID, XWORK_DEPENDENCY_ID}, {
            item["resolved_dependency_ref"] for item in graph_values
        })
        metadata = result["collection_metadata"]
        self.assertEqual(2, len(metadata["declarations"]))
        self.assertEqual(2, len(metadata["resolutions"]))
        self.assertEqual(2, len(metadata["installation_origins"]))
        self.assertEqual(2, len(metadata["edges"]))
        self.assertEqual(SNAPSHOT_ID, result["raw_snapshot_ids"][0])
        self.assertTrue(all(item["origin_attempt_id"] == ATTEMPT_ID for item in result["output"]["observations"]))
        self.assertTrue(all(item["evidence_references"] == [EVIDENCE_ID] for item in result["output"]["observations"]))

    def test_results_are_deterministic_and_have_task_attempt_linkage(self):
        work = self._work_package(self._local_b02_b03_records())
        first = run_provider(DEPENDENCY_GRAPH_PROVIDER, self._context(), work, attempt=self._attempt())
        second = run_provider(DEPENDENCY_GRAPH_PROVIDER, self._context(), work, attempt=self._attempt())
        self.assertEqual(first, second)
        self.assertEqual(TASK_ID, first["task_id"])
        self.assertEqual(ATTEMPT_ID, first["attempt_id"])
        for item in first["output"]["observations"]:
            self.assertEqual(4, UUID(item["observation_id"]).version)

    def test_missing_resolution_is_partial_without_negative_or_inferred_facts(self):
        inputs = self._local_b02_b03_records()
        inputs["resolutions"] = []
        inputs["installation_origins"] = []
        predicates = ("dependency.name", "dependency.version", "dependency.constraint", "dependency.graph")
        result = run_provider(
            DEPENDENCY_GRAPH_PROVIDER,
            self._context(),
            self._work_package(inputs, predicates),
            attempt=self._attempt(),
        )
        self.assertEqual("PARTIAL", result["status"])
        self.assertEqual(6, len(result["output"]["observations"]))
        self.assertNotIn("dependency.version", {item["predicate"] for item in result["output"]["observations"]})
        self.assertTrue(all(item["code"] == "UNKNOWN_VALUE" for item in result["warnings"]))
        self.assertEqual(2, len(result["collection_metadata"]["edges"]))

    def test_zero_observation_generic_batch_is_failed_not_collected(self):
        inputs = {
            "observation_batch": [],
            "provenance": self._provenance(),
            "evidence_reference_ids": [EVIDENCE_ID],
            "observed_at": "2026-12-06T00:00:01Z",
        }
        collected = DEPENDENCY_GRAPH_PROVIDER.provider.collect(
            self._context(), self._work_package(inputs, ("dependency.name",))
        ).to_record()
        self.assertEqual("FAILED", collected["status"])
        self.assertEqual([], collected["output"]["observations"])
        normalized = run_provider(
            DEPENDENCY_GRAPH_PROVIDER,
            self._context(),
            self._work_package(inputs, ("dependency.name",)),
            attempt=self._attempt(),
        )
        self.assertEqual("FAILED", normalized["status"])
        self.assertEqual([], normalized["output"]["observations"])

    def test_no_input_is_failed_and_does_not_publish_success(self):
        result = run_provider(
            DEPENDENCY_GRAPH_PROVIDER,
            self._context(),
            self._work_package({}, ("dependency.name",)),
            attempt=self._attempt(),
        )
        self.assertEqual("FAILED", result["status"])
        self.assertEqual([], result["output"]["observations"])

    def test_invalid_edge_relationship_and_unsupported_predicate_are_rejected(self):
        inputs = self._local_b02_b03_records()
        inputs["edges"][0]["relationship"] = "inferred"
        with self.assertRaises(DependencyGraphInputError):
            DEPENDENCY_GRAPH_PROVIDER.provider.collect(
                self._context(), self._work_package(inputs)
            )
        with self.assertRaises(DependencyGraphInputError):
            DEPENDENCY_GRAPH_PROVIDER.provider.collect(
                self._context(), self._work_package(self._local_b02_b03_records(), ("dependency.unknown",))
            )

    def test_bounded_input_and_resource_limits_are_enforced(self):
        class UnboundedRecords:
            def __deepcopy__(self, memo):
                return self

            def __iter__(self):
                raise AssertionError("unbounded records were iterated")

        inputs = self._local_b02_b03_records()
        inputs["declarations"] = UnboundedRecords()
        with self.assertRaises(DependencyGraphInputError):
            DEPENDENCY_GRAPH_PROVIDER.provider.collect(
                self._context(), self._work_package(inputs)
            )

        with self.assertRaises(ResourceLimitExceededError):
            DEPENDENCY_GRAPH_PROVIDER.provider.collect(
                self._context(max_expansions=1),
                self._work_package(self._local_b02_b03_records(), max_expansions=1),
            )

    def test_nonzero_network_or_download_usage_is_rejected(self):
        inputs = self._local_b02_b03_records()
        inputs["resource_usage"] = {"network_requests": 1, "download_bytes": 0}
        with self.assertRaises(DependencyGraphInputError):
            DEPENDENCY_GRAPH_PROVIDER.provider.collect(
                self._context(), self._work_package(inputs)
            )


if __name__ == "__main__":
    unittest.main()

