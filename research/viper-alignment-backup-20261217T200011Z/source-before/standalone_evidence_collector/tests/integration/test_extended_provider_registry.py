import json
import unittest
from pathlib import Path

from standalone_evidence_collector.providers import StaticProviderRegistry
from standalone_evidence_collector.providers.adapters.advisory_lookup import ADVISORY_LOOKUP_SPEC
from standalone_evidence_collector.providers.adapters.artifact_inspection import ARTIFACT_INSPECTION_SPEC
from standalone_evidence_collector.providers.adapters.build_context import BUILD_CONTEXT_PROVIDER_SPEC
from standalone_evidence_collector.providers.adapters.dependency_graph import DEPENDENCY_GRAPH_PROVIDER
from standalone_evidence_collector.providers.adapters.maven_registry_metadata import MAVEN_REGISTRY_METADATA_SPEC
from standalone_evidence_collector.providers.adapters.runtime_observation import PROVIDER_SPEC as RUNTIME_OBSERVATION_SPEC


class ExtendedProviderRegistryTests(unittest.TestCase):
    def test_extended_specs_register_without_unregistered_predicates(self):
        specifications = (
            MAVEN_REGISTRY_METADATA_SPEC,
            ARTIFACT_INSPECTION_SPEC,
            ADVISORY_LOOKUP_SPEC,
            DEPENDENCY_GRAPH_PROVIDER,
            BUILD_CONTEXT_PROVIDER_SPEC,
            RUNTIME_OBSERVATION_SPEC,
        )
        registry = StaticProviderRegistry(specifications)
        self.assertEqual(
            {
                "advisory-lookup",
                "artifact-inspection",
                "build-context",
                "dependency-graph",
                "maven-registry-metadata",
                "runtime-observation",
            },
            {item.provider_id for item in registry.specifications()},
        )
        fixture = json.loads(
            (Path(__file__).parents[2] / "fixtures" / "valid" / "complete_partial_bundle.json").read_text()
        )
        registered = set(fixture["fact_registry"]["predicate_registry"]["predicates"])
        for specification in registry.specifications():
            self.assertTrue(specification.read_only)
            self.assertTrue(set(specification.supported_predicates) <= registered)
            self.assertEqual(frozenset(), specification.allowed_operations)


if __name__ == "__main__":
    unittest.main()
