import copy
import unittest

from research_profiles.viper.decision import decide
from standalone_evidence_collector.serialization import with_bundle_digest
from standalone_evidence_collector.tests.test_contract_v2 import v2_candidate_fixture
from standalone_evidence_collector.validation import validate_bundle
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key
from standalone_patch_assist.assembler.resolution import component_identity_groups


class ComponentInstanceGroupingTests(unittest.TestCase):
    def _bundle(self, different=False):
        bundle = v2_candidate_fixture()
        bundle["fact_registry"]["facts"] = []
        bundle["request"]["task_definitions"][0]["provider_id"] = "package-context"
        component = next(s for s in bundle["identities"]["subjects"] if s["subject_id"].endswith("003"))
        component["subject_kind"] = "component_instance"
        component_material = {"ecosystem": "apk", "name": "openssl", "purl": "pkg:apk/alpine/openssl@3.1.4", "version": "3.1.4"}
        component["identity_key"] = deterministic_hash_key({"kind": "component_instance", "component": component_material, "location": "/a/lib.so"}, key_type="candidate")
        second = copy.deepcopy(component)
        second["subject_id"] = "00000000-0000-4000-8000-000000000081"
        second["identity_key"] = deterministic_hash_key({"kind": "component_instance", "component": component_material if not different else {**component_material, "version": "3.1.5"}, "location": "/b/lib.so"}, key_type="candidate")
        bundle["identities"]["subjects"].append(second)
        finding = next(r for r in bundle["fact_registry"]["relations"] if r["predicate"] == "finding.affects")
        finding["object"] = {"identity_kind": "component_instance", "identity_id": component["subject_id"]}
        finding["relation_key"] = deterministic_hash_key({k: finding[k] for k in ("predicate", "subject", "object")}, key_type="relation")
        second_relation = copy.deepcopy(finding)
        second_relation["relation_id"] = "00000000-0000-4000-8000-000000000082"
        second_relation["object"]["identity_id"] = second["subject_id"]
        second_relation["relation_key"] = deterministic_hash_key({k: second_relation[k] for k in ("predicate", "subject", "object")}, key_type="relation")
        bundle["fact_registry"]["relations"].append(second_relation)
        template = copy.deepcopy(bundle["observations"][0])
        for number, subject, location in ((83, component["subject_id"], "/a/lib.so"), (84, second["subject_id"], "/b/lib.so")):
            for offset, (predicate, value) in enumerate((("component.name", "openssl"), ("package.installed_version", "3.1.4"), ("package.manager", "apk"), ("component.location", location))):
                record = copy.deepcopy(template)
                record.update(observation_id=f"00000000-0000-4000-8000-{number + offset:012d}", predicate=predicate, subject_ref=subject,
                              observation_key=deterministic_hash_key({"number": number + offset}, key_type="observation"),
                              value={"value_type": "string", "value": value})
                record.pop("subject_proposal", None)
                bundle["observations"].append(record)
        return with_bundle_digest(bundle)

    def test_same_component_material_across_instances_is_one_component_for_viper(self):
        bundle = self._bundle()
        self.assertTrue(validate_bundle(bundle).valid, validate_bundle(bundle).issues)
        self.assertEqual(1, len(component_identity_groups(bundle, {"00000000-0000-4000-8000-000000000003", "00000000-0000-4000-8000-000000000081"})))
        self.assertEqual("SELECTED", decide(bundle, {}, authority=lambda *_: True).status)

    def test_different_component_material_remains_ambiguous(self):
        bundle = self._bundle(different=True)
        self.assertEqual(2, len(component_identity_groups(bundle, {"00000000-0000-4000-8000-000000000003", "00000000-0000-4000-8000-000000000081"})))
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(bundle, {}, authority=lambda *_: True).status)


if __name__ == "__main__":
    unittest.main()
