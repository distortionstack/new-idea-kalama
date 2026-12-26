"""Synthetic trust-boundary checks; fixtures are not experimental evidence."""

import copy
import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from standalone_evidence_collector.tests.test_contract_v2 import v2_candidate_fixture
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key
from standalone_patch_assist.assembler.resolution import resolve_evidence
from standalone_patch_assist.assembler.authority import PackageAvailabilityAuthority


CANDIDATE = '00000000-0000-4000-8000-000000000095'
FINDING = '00000000-0000-4000-8000-000000000099'
COMPONENT = '00000000-0000-4000-8000-000000000003'


def independent_review(kind, record, bundle):
    # Test-only stand-in for a host verifier that already inspected source bytes.
    if bundle['request']['task_definitions'][0]['provider_id'] != 'candidate-availability':
        return False
    if kind == 'source':
        return record.get('source_identity_id') == bundle['sources'][0]['source_identity_id']
    if kind == 'availability':
        return record.get('subject_ref') == CANDIDATE
    if kind != 'relation' or record.get('verification', {}).get('method') != 'review':
        return False
    predicate = record.get('predicate')
    return ((predicate == 'finding.affects' and record['subject']['identity_id'] == FINDING
             and record['object']['identity_id'] == COMPONENT)
            or (predicate == 'candidate.corrects' and record['subject']['identity_id'] == CANDIDATE
                and record['object']['identity_id'] == FINDING))


class AuthorityIntegrationTests(unittest.TestCase):
    def test_package_authority_verifies_content_and_rejects_digest_mismatch(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "Packages"
            raw = b"Package: openjdk-8-jre-headless\nVersion: 8u292-b10-0+deb9u1\n\n"
            path.write_bytes(raw)
            source_id, acquisition_id, snapshot_id, content_id = [f"00000000-0000-4000-8000-{i:012d}" for i in range(201, 205)]
            evidence_id = "00000000-0000-4000-8000-000000000205"
            candidate_id = "00000000-0000-4000-8000-000000000206"
            resource_id = "00000000-0000-4000-8000-000000000207"
            bundle = {
                "sources": [{"source_identity_id": source_id, "trust": "unknown", "locator": {"kind": "file_path", "value": str(path)}}],
                "acquisitions": [{"acquisition_event_id": acquisition_id, "source_identity_id": source_id, "status": "succeeded", "request_id": "r"}],
                "snapshots": [{"snapshot_identity_id": snapshot_id, "acquisition_event_id": acquisition_id, "content_identity_id": content_id}],
                "contents": [{"content_identity_id": content_id, "digest": {"algorithm": "sha256", "value": hashlib.sha256(raw).hexdigest()}, "byte_length": len(raw)}],
                "evidence_references": [{"evidence_reference_id": evidence_id, "source_identity_id": source_id, "acquisition_event_id": acquisition_id, "snapshot_identity_id": snapshot_id, "content_identity_id": content_id}],
                "identities": {"candidates": [{"candidate_id": candidate_id, "name": "openjdk-8-jre-headless", "version": "8u292-b10-0+deb9u1"}], "resources": [{"resource_id": resource_id, "candidate_id": candidate_id}]},
                "request": {"request_id": "r"},
            }
            authority = PackageAvailabilityAuthority(allowed_hosts=(), allowed_urls=(), allowed_paths=(tmp,))
            record = {"predicate": "package.available_version", "subject_ref": candidate_id, "value": {"value_type": "version", "value": "8u292-b10-0+deb9u1"}, "provenance": {"source_identity_id": source_id}}
            self.assertTrue(authority("source", bundle["sources"][0], bundle))
            self.assertTrue(authority("availability", record, bundle))
            bundle["contents"][0]["digest"]["value"] = "0" * 64
            self.assertFalse(authority("source", bundle["sources"][0], bundle))

    def test_independent_review_is_required_despite_claimed_verified_metadata(self):
        bundle = v2_candidate_fixture()
        self.assertFalse(resolve_evidence(bundle).relations('candidate.corrects'))
        self.assertFalse(resolve_evidence(bundle, authority=lambda *_: False).relations('candidate.corrects'))
        self.assertEqual(1, len(resolve_evidence(bundle, authority=independent_review).relations('candidate.corrects')))
        for mutation in ('producer', 'method', 'candidate', 'finding', 'provenance', 'conflict'):
            changed = copy.deepcopy(bundle)
            relation = next(r for r in changed['fact_registry']['relations'] if r['predicate'] == 'candidate.corrects')
            if mutation == 'producer':
                changed['request']['task_definitions'][0]['provider_id'] = 'untrusted-producer'
            elif mutation == 'method':
                relation['verification']['method'] = 'unapproved'
            elif mutation in ('candidate', 'finding'):
                endpoint = 'subject' if mutation == 'candidate' else 'object'
                relation[endpoint]['identity_id'] = COMPONENT
                relation['relation_key'] = deterministic_hash_key({k: relation[k] for k in ('predicate', 'subject', 'object')}, key_type='relation')
            elif mutation == 'provenance':
                relation['evidence_reference_ids'] = []
            else:
                contradictory = copy.deepcopy(relation)
                contradictory['verification']['status'] = 'CONFLICTING'
                changed['fact_registry']['relations'].append(contradictory)
            self.assertFalse(resolve_evidence(changed, authority=independent_review).relations('candidate.corrects'), mutation)

    def test_availability_does_not_prove_compatibility(self):
        bundle = v2_candidate_fixture()
        self.assertFalse(resolve_evidence(bundle).candidate_availability(CANDIDATE))
        view = resolve_evidence(bundle, authority=independent_review)
        self.assertTrue(view.candidate_availability(CANDIDATE))
        self.assertFalse(view.relations('candidate.compatible'))
        view = resolve_evidence(bundle, authority=lambda kind, record, data: kind == 'relation')
        self.assertFalse(view.candidate_availability(CANDIDATE))

    def test_different_instances_are_not_authorized_as_one(self):
        bundle = v2_candidate_fixture()
        instance = copy.deepcopy(bundle['identities']['subjects'][1])
        instance['subject_id'] = '00000000-0000-4000-8000-000000000081'
        instance['subject_kind'] = 'component_instance'
        bundle['identities']['subjects'].append(instance)
        relation = copy.deepcopy(bundle['fact_registry']['relations'][0])
        relation['object'] = {'identity_kind': 'component_instance', 'identity_id': instance['subject_id']}
        relation['relation_key'] = deterministic_hash_key({k: relation[k] for k in ('predicate', 'subject', 'object')}, key_type='relation')
        bundle['fact_registry']['relations'].append(relation)
        view = resolve_evidence(bundle, authority=independent_review)
        self.assertEqual(1, len(view.relations('finding.affects', object=COMPONENT)))
        self.assertFalse(view.relations('finding.affects', object=instance['subject_id']))


if __name__ == '__main__':
    unittest.main()
