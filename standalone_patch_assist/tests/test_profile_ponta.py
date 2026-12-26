"""Offline fail-closed Ponta profile checks."""
import copy
import json
import unittest

from research_profiles.ponta.decision import decide
from standalone_patch_assist.tests.test_profile_pipeline import synthetic_bundle
from standalone_evidence_collector.tests.test_contract_v2 import v2_candidate_fixture
from standalone_evidence_collector.serialization import with_bundle_digest
from standalone_evidence_collector.validation import validate_bundle
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key


class PontaProfileTests(unittest.TestCase):
    def test_candidate_relations_must_match_context(self):
        bundle = v2_candidate_fixture()
        component, candidate = "00000000-0000-4000-8000-000000000003", "00000000-0000-4000-8000-000000000095"
        for n, predicate, value in ((83, "component.purl", "pkg:maven/example/openssl@3.1.4"), (84, "source.path", "/app/pom.xml")):
            observation = copy.deepcopy(bundle["observations"][0])
            observation.update(observation_id=f"00000000-0000-4000-8000-{n:012d}",
                               observation_key=deterministic_hash_key({"id": n}, key_type="observation"), predicate=predicate,
                               subject_ref=component, value={"value_type": "string", "value": value})
            bundle["observations"].append(observation)
        component_identity = next(item for item in bundle["identities"]["subjects"] if item["subject_id"] == component)
        attributes = {key: value for key, value in json.loads(component_identity["identity_key"]["canonical_form"]).items() if key != "kind"}
        name = next(item for item in bundle["observations"] if item["predicate"] == "component.name")
        name.pop("subject_ref")
        name["subject_proposal"] = {"subject_kind": "component", "discovery_ref": "00000000-0000-4000-8000-000000000001", "attributes": attributes}
        relation = copy.deepcopy(bundle["fact_registry"]["relations"][0])
        relation.update(relation_id="00000000-0000-4000-8000-000000000085", predicate="candidate.compatible",
                        subject={"identity_kind": "candidate", "identity_id": candidate}, object={"identity_kind": "component", "identity_id": component})
        relation["relation_key"] = deterministic_hash_key({k: relation[k] for k in ("predicate", "subject", "object")}, key_type="relation")
        bundle["fact_registry"]["relations"].append(relation)
        bundle = with_bundle_digest(bundle)
        self.assertTrue(validate_bundle(bundle).valid, validate_bundle(bundle).issues)
        self.assertEqual("SELECTED", decide(bundle, {}, authority=lambda *_: True).status)
        no_control = copy.deepcopy(bundle)
        no_control["observations"] = [r for r in no_control["observations"] if r["predicate"] != "source.path"]
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(with_bundle_digest(no_control), {}, authority=lambda *_: True).status)
        multiple = copy.deepcopy(bundle)
        finding = copy.deepcopy(next(s for s in multiple['identities']['subjects'] if s['subject_kind'] == 'finding'))
        finding['subject_id'] = '00000000-0000-4000-8000-000000000078'
        finding['identity_key'] = deterministic_hash_key({'kind': 'finding', 'id': finding['subject_id']}, key_type='candidate')
        multiple['identities']['subjects'].append(finding)
        finding_observation = copy.deepcopy(next(r for r in multiple['observations'] if r['predicate'] == 'vulnerability.id'))
        finding_observation.update(observation_id='00000000-0000-4000-8000-000000000077', subject_ref=finding['subject_id'],
                                   observation_key=deterministic_hash_key({'finding': finding['subject_id']}, key_type='observation'))
        multiple['observations'].append(finding_observation)
        binding = copy.deepcopy(next(r for r in multiple['fact_registry']['relations'] if r['predicate'] == 'finding.affects'))
        binding['relation_id'] = '00000000-0000-4000-8000-000000000076'
        binding['subject']['identity_id'] = finding['subject_id']
        binding['relation_key'] = deterministic_hash_key({k: binding[k] for k in ('predicate', 'subject', 'object')}, key_type='relation')
        multiple['fact_registry']['relations'].append(binding)
        self.assertEqual('INSUFFICIENT_EVIDENCE', decide(with_bundle_digest(multiple), {}, authority=lambda *_: True).status)
        correction = copy.deepcopy(next(r for r in multiple['fact_registry']['relations'] if r['predicate'] == 'candidate.corrects'))
        correction['relation_id'] = '00000000-0000-4000-8000-000000000075'
        correction['object']['identity_id'] = finding['subject_id']
        correction['relation_key'] = deterministic_hash_key({k: correction[k] for k in ('predicate', 'subject', 'object')}, key_type='relation')
        multiple['fact_registry']['relations'].append(correction)
        self.assertEqual('SELECTED', decide(with_bundle_digest(multiple), {}, authority=lambda *_: True).status)
        ambiguous = copy.deepcopy(multiple)
        instance = copy.deepcopy(next(s for s in ambiguous['identities']['subjects'] if s['subject_id'] == component))
        instance.update(subject_id='00000000-0000-4000-8000-000000000074', subject_kind='component_instance',
                        identity_key=deterministic_hash_key({'kind': 'component_instance', 'location': '/other/lib.jar'}, key_type='candidate'))
        ambiguous['identities']['subjects'].append(instance)
        name = copy.deepcopy(next(r for r in ambiguous['observations'] if r['predicate'] == 'component.name'))
        name.update(observation_id='00000000-0000-4000-8000-000000000073', subject_ref=instance['subject_id'],
                    observation_key=deterministic_hash_key({'instance': instance['subject_id']}, key_type='observation'))
        name.pop('subject_proposal', None)
        ambiguous['observations'].append(name)
        other_binding = next(r for r in ambiguous['fact_registry']['relations'] if r['relation_id'] == binding['relation_id'])
        other_binding['object'] = {'identity_kind': 'component_instance', 'identity_id': instance['subject_id']}
        other_binding['relation_key'] = deterministic_hash_key({k: other_binding[k] for k in ('predicate', 'subject', 'object')}, key_type='relation')
        self.assertEqual('INSUFFICIENT_EVIDENCE', decide(with_bundle_digest(ambiguous), {}, authority=lambda *_: True).status)
        wrong = copy.deepcopy(bundle)
        wrong_relation = next(item for item in wrong["fact_registry"]["relations"] if item["predicate"] == "candidate.compatible")
        wrong_relation["subject"]["identity_id"] = wrong["identities"]["candidates"][0]["candidate_id"]
        wrong_relation["relation_key"] = deterministic_hash_key({k: wrong_relation[k] for k in ("predicate", "subject", "object")}, key_type="relation")
        wrong = with_bundle_digest(wrong)
        self.assertTrue(validate_bundle(wrong).valid, validate_bundle(wrong).issues)
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(wrong, {}, authority=lambda *_: True).status)
        wrong_context = copy.deepcopy(bundle)
        other = copy.deepcopy(next(s for s in wrong_context['identities']['subjects'] if s['subject_id'] == component))
        other['subject_id'] = '00000000-0000-4000-8000-000000000072'
        other['identity_key'] = deterministic_hash_key({'kind': 'component', 'name': 'other'}, key_type='candidate')
        wrong_context['identities']['subjects'].append(other)
        wrong_relation = next(r for r in wrong_context['fact_registry']['relations'] if r['predicate'] == 'candidate.compatible')
        wrong_relation['object']['identity_id'] = other['subject_id']
        wrong_relation['relation_key'] = deterministic_hash_key({k: wrong_relation[k] for k in ('predicate', 'subject', 'object')}, key_type='relation')
        wrong_context = with_bundle_digest(wrong_context)
        self.assertTrue(validate_bundle(wrong_context).valid, validate_bundle(wrong_context).issues)
        self.assertEqual('INSUFFICIENT_EVIDENCE', decide(wrong_context, {}, authority=lambda *_: True).status)
        relation["verification"]["status"] = "UNKNOWN"
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(with_bundle_digest(bundle), {}, authority=lambda *_: True).status)

    def test_unrelated_constraint_does_not_establish_candidate_compatibility(self):
        bundle = synthetic_bundle(("component.purl", "pkg:maven/example/openssl@3.1.4"),
                                  ("source.path", "/app/pom.xml"),
                                  ("vulnerability.fixed_version", "3.2.0"),
                                  ("dependency.constraint", ">=3.0"))
        bundle["observations"][-1]["subject_ref"] = bundle["request"]["target"]["identity_id"]
        self.assertNotEqual("SELECTED", decide(bundle, {}).status)

    def test_missing_evidence_cannot_be_overridden_and_does_not_mutate(self):
        bundle = {"request": {}, "evidence_references": []}
        original = copy.deepcopy(bundle)
        result = decide(bundle, {"fix_strategy": "DEPENDENCY_CHANGE"})
        self.assertEqual(result.status, "INSUFFICIENT_EVIDENCE")
        self.assertIsNone(result.execution_mechanism_id)
        self.assertTrue(result.applied_rule_ids)
        self.assertEqual(bundle, original)

    def test_only_scoped_referenced_evidence_is_retained(self):
        bundle = {
            "request": {"request_id": "r", "target": "t", "task_definitions": []},
            "tasks": [{"request_id": "r", "target": "t", "attempt_ids": ["a"]}],
            "evidence_references": [{"evidence_reference_id": "e"}],
            "observations": [{"predicate": "component.name", "value": "lib", "status": "CONFIRMED", "origin_attempt_id": "a", "evidence_reference_ids": ["e", "unknown"]}],
        }
        self.assertEqual(decide(bundle, {}).evidence_references, ("e",))
        bundle["observations"][0]["status"] = "CONFLICTING"
        result = decide(bundle, {})
        self.assertEqual(result.status, "CONFLICTING_EVIDENCE")
        self.assertEqual(result.evidence_references, ("e",))

    def test_invalid_inputs(self):
        with self.assertRaises(TypeError):
            decide([], {})
