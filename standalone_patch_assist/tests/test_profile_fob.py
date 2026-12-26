import json
import copy
from pathlib import Path
import unittest

from research_profiles.fixing_outside_the_box.decision import decide
from standalone_patch_assist.tests.test_profile_pipeline import synthetic_bundle
from standalone_evidence_collector.tests.test_contract_v2 import v2_candidate_fixture
from standalone_evidence_collector.serialization import with_bundle_digest
from standalone_evidence_collector.validation import validate_bundle
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key
from standalone_patch_assist.profile_pipeline import compose_profiled_bundle



class FobProfileTests(unittest.TestCase):
    def test_prior_artifact_is_bound_to_affected_instance(self):
        bundle = v2_candidate_fixture()
        instance = bundle['identities']['subjects'][1]
        instance['subject_kind'] = 'component_instance'
        instance['identity_key'] = deterministic_hash_key({'kind': 'component_instance', 'component': 'openssl', 'location': '/app/lib.so'}, key_type='candidate')
        bundle['fact_registry']['facts'] = []
        binding = bundle['fact_registry']['relations'][0]
        binding['object']['identity_kind'] = 'component_instance'
        binding['relation_key'] = deterministic_hash_key({k: binding[k] for k in ('predicate', 'subject', 'object')}, key_type='relation')
        relation = copy.deepcopy(binding)
        relation.update(relation_id='00000000-0000-4000-8000-000000000080', predicate='artifact.previously_used',
                        subject={'identity_kind': 'candidate', 'identity_id': '00000000-0000-4000-8000-000000000095'},
                        temporal_context={'observed_at': '2026-01-01T00:00:00Z'})
        relation['relation_key'] = deterministic_hash_key({k: relation[k] for k in ('predicate', 'subject', 'object')}, key_type='relation')
        bundle['fact_registry']['relations'].append(relation)
        for index, (predicate, subject, value) in enumerate((('artifact.digest', relation['subject']['identity_id'], 'sha256:' + 'a' * 64), ('component.location', instance['subject_id'], '/app/lib.so'))):
            record = copy.deepcopy(bundle['observations'][0])
            record.update(observation_id=f'00000000-0000-4000-8000-{82 + index:012d}', predicate=predicate, subject_ref=subject,
                          observation_key=deterministic_hash_key({'predicate': predicate, 'subject': subject}, key_type='observation'),
                          value={'value_type': 'string', 'value': value})
            bundle['observations'].append(record)
        bundle = with_bundle_digest(bundle)
        self.assertTrue(validate_bundle(bundle).valid, validate_bundle(bundle).issues)
        result = compose_profiled_bundle(bundle, {'tactic_id': 'FOB-23'}, profile='fixing_outside_the_box', authority=lambda *_: True)
        self.assertEqual('UNSUPPORTED_MECHANISM', result.decision.status)
        self.assertEqual('FOB-23', result.decision.research_strategy_id)
        next(item for item in bundle['fact_registry']['relations'] if item['predicate'] == 'artifact.previously_used')['verification']['status'] = 'UNKNOWN'
        self.assertEqual('UNSUPPORTED_MECHANISM', decide(with_bundle_digest(bundle), {'tactic_id': 'FOB-23'}).status)

    def test_component_proposal_resolves_only_when_unambiguous(self):
        bundle = synthetic_bundle(("package.installed_version", "3.1"), ("package.manager", "apk"), ("vulnerability.fixed_version", "3.2"))
        record = bundle["observations"][1]
        component = record.pop("subject_ref")
        record["subject_proposal"] = {"discovery_ref": component, "subject_kind": "component"}
        self.assertEqual("SELECTED", decide(bundle, {"tactic_id": "FOB-01"}).status)
        duplicate = copy.deepcopy(next(item for item in bundle["identities"]["subjects"] if item["subject_id"] == component))
        duplicate["subject_id"] = "other-component"
        duplicate["discovery_ref"] = component
        bundle["identities"]["subjects"].append(duplicate)
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(bundle, {}).status)

    def test_existing_bundle_resolves_component_proposal(self):
        path = Path(__file__).resolve().parents[2] / "standalone_patch_assist/artifacts/ec-fix-01/B02_ARTIFACT_REPLACEMENT/evidence_bundle.json"
        decision = decide(json.loads(path.read_text()), {})
        self.assertNotIn("target vulnerability and component binding", decision.missing_requirements)
        self.assertNotIn("Exactly one affected component", decision.reason)

    def test_package_route_requires_component_bound_ownership(self):
        bundle = synthetic_bundle(("package.installed_version", "3.1"), ("package.manager", "apk"), ("vulnerability.fixed_version", "3.2"))
        self.assertEqual("SELECTED", decide(bundle, {"tactic_id": "FOB-01"}).status)
        for record in bundle["observations"]:
            if record["predicate"] in {"package.installed_version", "package.manager", "vulnerability.fixed_version"}:
                record["subject_ref"] = bundle["request"]["target"]["identity_id"]
        for tactic in ("FOB-01", "FOB-02", "FOB-03", "FOB-31"):
            self.assertNotEqual("SELECTED", decide(bundle, {"tactic_id": tactic}).status)

    def test_patch_only_scope_rejects_removed_tactics_and_omits_ambiguous_routes(self):
        bundle = synthetic_bundle(("package.installed_version", "3.1"), ("package.manager", "apk"), ("vulnerability.fixed_version", "3.2"))
        result = decide(bundle, {})
        self.assertEqual("SELECTED", result.status)
        self.assertEqual("FOB-01", result.research_strategy_id)
        self.assertFalse({"FOB-03", "FOB-21", "FOB-23", "FOB-29", "FOB-30", "FOB-31", "FOB-35"}
                         & {item.research_strategy_id for item in result.alternatives})
        for tactic in ("FOB-03", "FOB-14", "FOB-19", "FOB-21", "FOB-23", "FOB-29", "FOB-30", "FOB-31", "FOB-35"):
            self.assertEqual("UNSUPPORTED_MECHANISM", decide(bundle, {"tactic_id": tactic}).status, tactic)

    def test_unrelated_artifact_digest_does_not_establish_restore(self):
        bundle = synthetic_bundle(("component.location", "/app/library.jar"), ("artifact.digest", "digest"))
        bundle["observations"][-1]["subject_ref"] = bundle["request"]["target"]["identity_id"]
        result = decide(bundle, {})
        self.assertNotIn("FOB-23", [item.research_strategy_id for item in result.alternatives])

    def test_inventory_matches_source(self):
        root = Path(__file__).resolve().parents[2]
        source = json.loads((root / "research/research_profiles_rd01/fixing_outside_the_box/definitions.json").read_text())
        profile = json.loads((root / "research_profiles/fixing_outside_the_box/definitions.json").read_text())
        self.assertEqual(profile["tactics"], source["tactics"])
        self.assertEqual(len(profile["tactics"]), 44)

    def test_missing_evidence_cannot_generate(self):
        bundle = {"evidence_references": [{"evidence_reference_id": "ref-1"}]}
        for controls in ({}, {"research_strategy": "FOB-01"}):
            result = decide(bundle, controls)
            self.assertEqual(result.status, "INSUFFICIENT_EVIDENCE")
            self.assertEqual(result.profile_id, "fixing_outside_the_box")
            self.assertIsNone(result.execution_mechanism_id)
            self.assertFalse(result.evidence_references)
            self.assertTrue(result.reason)
            self.assertTrue(result.missing_requirements)
        excluded = decide(bundle, {"research_strategy": "FOB-35"})
        self.assertEqual("UNSUPPORTED_MECHANISM", excluded.status)
        self.assertFalse(excluded.missing_requirements)
        self.assertEqual(bundle["evidence_references"][0]["evidence_reference_id"], "ref-1")

    def test_invalid_boundary(self):
        with self.assertRaises(TypeError):
            decide([], {})
