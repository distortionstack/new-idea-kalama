import copy
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from standalone_patch_assist.assembler.authority import TrivyFindingAuthority


class TrivyAuthorityTests(unittest.TestCase):
    def test_pinned_report_and_exact_finding_instance(self):
        item = {'VulnerabilityID': 'CVE-TEST', 'PkgName': 'g:lib', 'PkgPath': 'app/lib.jar',
                'InstalledVersion': '1', 'PkgIdentifier': {'UID': 'u1', 'PURL': 'pkg:maven/g/lib@1'}}
        package = {'Name': 'g:lib', 'FilePath': 'app/lib.jar', 'Version': '1', 'Identifier': item['PkgIdentifier']}
        report = {'ArtifactName': 'image:tag', 'ArtifactID': 'image-digest', 'ArtifactType': 'container_image',
                  'Results': [{'Vulnerabilities': [item], 'Packages': [package]}]}
        relation = {'predicate': 'finding.affects', 'subject': {'identity_kind': 'finding', 'identity_id': 'f'},
                    'object': {'identity_kind': 'component_instance', 'identity_id': 'i'},
                    'verification': {'method': 'trivy-json-pointer-v1'}, 'evidence_reference_ids': ['e']}
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'report.json'
            raw = json.dumps(report).encode()
            path.write_bytes(raw)
            digest = hashlib.sha256(raw).hexdigest()
            bundle = {'request': {'target_reference': {'requested_reference': 'image:tag', 'expected_image_identity': 'image-digest'}},
                      'identities': {'subjects': [
                          {'subject_id': 'f', 'identity_key': {'canonical_form': json.dumps({'vulnerability_id': 'CVE-TEST', 'pkg_uid': 'u1'})}},
                          {'subject_id': 'i', 'identity_key': {'canonical_form': json.dumps({'component': {'purl': 'pkg:maven/g/lib@1', 'version': '1'}, 'location': 'app/lib.jar'})}}]},
                      'sources': [{'source_identity_id': 's', 'trust': 'trusted', 'locator': {'kind': 'file_path', 'value': str(path)}}],
                      'acquisitions': [{'acquisition_event_id': 'q', 'source_identity_id': 's', 'status': 'succeeded'}],
                      'evidence_references': [{'evidence_reference_id': 'e', 'source_identity_id': 's', 'acquisition_event_id': 'q', 'content_identity_id': 'c', 'locator': {'kind': 'json_pointer', 'value': '/Results/0/Vulnerabilities/0'}}],
                      'contents': [{'content_identity_id': 'c', 'digest': {'value': digest}}]}
            verifier = TrivyFindingAuthority(path, digest)
            self.assertTrue(verifier('relation', relation, bundle))
            wrong = copy.deepcopy(bundle)
            wrong['identities']['subjects'][0]['identity_key']['canonical_form'] = json.dumps({'vulnerability_id': 'OTHER', 'pkg_uid': 'u1'})
            self.assertFalse(verifier('relation', relation, wrong))
            wrong = copy.deepcopy(bundle)
            wrong['identities']['subjects'][1]['identity_key']['canonical_form'] = json.dumps({'component': {'purl': 'pkg:maven/g/lib@1', 'version': '1'}, 'location': 'other.jar'})
            self.assertFalse(verifier('relation', relation, wrong))
            report['Results'][0]['Packages'].append(copy.deepcopy(package))
            path.write_text(json.dumps(report))
            self.assertFalse(verifier('relation', relation, bundle))
            self.assertFalse(TrivyFindingAuthority(path, hashlib.sha256(path.read_bytes()).hexdigest())('relation', relation, bundle))
            bundle['sources'][0]['trust'] = 'unknown'
            self.assertFalse(verifier('relation', relation, bundle))
