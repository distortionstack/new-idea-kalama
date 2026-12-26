import copy
import json
import unittest

from research_profiles.viper.decision import decide
from standalone_evidence_collector.tests.test_contract_v2 import v2_candidate_fixture
from standalone_evidence_collector.serialization import with_bundle_digest
from standalone_evidence_collector.validation import validate_bundle
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key


class ViperRelationTests(unittest.TestCase):
    def test_component_proposal_is_resolved_before_relation_scope(self):
        bundle = v2_candidate_fixture()
        bundle["request"]["task_definitions"][0]["provider_id"] = "package-context"
        component = next(item for item in bundle["identities"]["subjects"] if item["subject_kind"] == "component")
        attributes = {key: value for key, value in json.loads(component["identity_key"]["canonical_form"]).items() if key != "kind"}
        name = next(item for item in bundle["observations"] if item["predicate"] == "component.name")
        name.pop("subject_ref")
        name["subject_proposal"] = {"subject_kind": "component", "discovery_ref": "00000000-0000-4000-8000-000000000001", "attributes": attributes}
        component_id = component["subject_id"]
        for n, predicate, value in ((182, "package.installed_version", "3.1.4"), (183, "package.manager", "apk")):
            record = copy.deepcopy(bundle["observations"][0])
            record.update(observation_id=f"00000000-0000-4000-8000-{n:012d}",
                          observation_key=deterministic_hash_key({"id": n}, key_type="observation"), predicate=predicate,
                          subject_ref=component_id, value={"value_type": "string", "value": value})
            bundle["observations"].append(record)
        self.assertEqual("SELECTED", decide(with_bundle_digest(bundle), {}, authority=lambda *_: True).status)
        mismatched = copy.deepcopy(bundle)
        mismatched_name = next(item for item in mismatched["observations"] if item["predicate"] == "component.name")
        mismatched_name["subject_proposal"]["attributes"]["purl"] = "pkg:apk/alpine/other@3.1.4"
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(with_bundle_digest(mismatched), {}, authority=lambda *_: True).status)

    def test_finding_relation_binds_component(self):
        bundle = v2_candidate_fixture()
        bundle["request"]["task_definitions"][0]["provider_id"] = "package-context"
        component = "00000000-0000-4000-8000-000000000003"
        for n, predicate, value in ((82, "component.name", "openssl"), (83, "package.installed_version", "3.1.4"), (84, "package.manager", "apk")):
            record = copy.deepcopy(bundle["observations"][0])
            record.update(observation_id=f"00000000-0000-4000-8000-{n:012d}",
                          observation_key=deterministic_hash_key({"id": n}, key_type="observation"), predicate=predicate,
                          subject_ref=component, value={"value_type": "string", "value": value})
            bundle["observations"].append(record)
        bundle = with_bundle_digest(bundle)
        self.assertTrue(validate_bundle(bundle).valid, validate_bundle(bundle).issues)
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(bundle, {}).status)
        self.assertEqual("SELECTED", decide(bundle, {}, authority=lambda *_: True).status)
        bundle["fact_registry"]["relations"][0]["verification"]["status"] = "UNKNOWN"
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(bundle, {}).status)
