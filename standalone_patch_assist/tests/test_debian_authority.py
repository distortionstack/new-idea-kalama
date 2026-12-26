import copy
import hashlib
import json
import unittest
from unittest.mock import patch

from standalone_evidence_collector.tests.test_contract_v2 import v2_candidate_fixture
from standalone_evidence_collector.validation import validate_bundle
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key
from standalone_patch_assist.assembler import authority as authority_module
from standalone_patch_assist.assembler import relation_producer as producer_module
from standalone_patch_assist.assembler.authority import (
    DebianPackageCompatibilityAuthority,
    DebianSecurityTrackerAuthority,
)
from standalone_patch_assist.assembler.relation_producer import produce_debian_candidate_correction
from standalone_patch_assist.assembler.resolution import resolve_evidence
from standalone_patch_assist.pipeline import build_host_authority


CANDIDATE = "00000000-0000-4000-8000-000000000095"
FINDING = "00000000-0000-4000-8000-000000000099"
URL = "https://security-tracker.debian.org/tracker/CVE-2099-0001"
REPO_URL = "https://archive.debian.org/debian/dists/bookworm/main/binary-amd64/Packages.gz"
METADATA = b"Package: openssl\nVersion: 3.2\nSource: openssl\nArchitecture: amd64\nDepends: libc6\n\n"
HTML = b"""<html><body><h1>CVE-2099-0001</h1><table>
<tr><td>openssl</td><td>source</td><td>bookworm</td><td>3.1</td></tr>
</table></body></html>"""


class _Response:
    def __init__(self, raw):
        self.raw = raw
        self.position = 0

    def read(self, limit=-1):
        if limit < 0:
            data = self.raw[self.position:]
            self.position = len(self.raw)
            return data
        data = self.raw[self.position:self.position + limit]
        self.position += len(data)
        return data

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _Opener:
    def __init__(self, raw):
        self.raw = raw

    def open(self, request, timeout=None):
        return _Response(METADATA if request.full_url == REPO_URL else self.raw)


def _bundle():
    bundle = v2_candidate_fixture()
    bundle["request"]["task_definitions"][0]["provider_id"] = "trivy-import"
    bundle["fact_registry"]["relations"] = [
        item for item in bundle["fact_registry"]["relations"]
        if item.get("predicate") != "candidate.corrects"
    ]
    candidate = next(item for item in bundle["identities"]["candidates"]
                     if item.get("candidate_id") == CANDIDATE)
    candidate.update({
        "name": "openssl",
        "version": "3.2",
        "purl": "pkg:deb/debian/openssl@3.2?arch=amd64&distro=debian-12",
    })
    candidate["candidate_key"] = deterministic_hash_key(
        {"ecosystem": "deb", "name": "openssl", "namespace": "debian",
         "purl": candidate["purl"], "version": "3.2"},
        key_type="candidate",
    )
    finding = next(item for item in bundle["identities"]["subjects"]
                   if item.get("subject_id") == FINDING)
    canonical_form = json.dumps({
        "kind": "finding",
        "pkg_uid": "pkg-uid-1",
        "vulnerability_id": "CVE-2099-0001",
    })
    finding["identity_key"] = {
        "key_type": "candidate",
        "canonical_form": canonical_form,
        "digest": {
            "algorithm": "sha256",
            "encoding": "hex",
            "value": hashlib.sha256(canonical_form.encode()).hexdigest(),
        },
    }
    source_id, acquisition_id, content_id, snapshot_id, evidence_id = [
        f"00000000-0000-4000-8000-{index:012d}" for index in range(401, 406)
    ]
    digest = hashlib.sha256(METADATA).hexdigest()
    source = copy.deepcopy(bundle["sources"][0])
    source.update(source_identity_id=source_id, source_key=deterministic_hash_key(
        {"authority": "package-acquisition", "locator": {"kind": "uri", "value": REPO_URL}}, key_type="source"),
        source_type="registry", authority="package-acquisition", trust="unknown",
        locator={"kind": "uri", "value": REPO_URL})
    bundle["sources"].append(source)
    acquisition = copy.deepcopy(bundle["acquisitions"][0])
    acquisition.update(acquisition_event_id=acquisition_id, source_identity_id=source_id,
                       method="download", transport="http")
    bundle["acquisitions"].append(acquisition)
    content = copy.deepcopy(bundle["contents"][0])
    content.update(content_identity_id=content_id,
                   content_key=deterministic_hash_key({"sha256": digest}, key_type="content"),
                   digest={"algorithm": "sha256", "encoding": "hex", "value": digest},
                   byte_length=len(METADATA), media_type="application/octet-stream")
    bundle["contents"].append(content)
    snapshot = copy.deepcopy(bundle["snapshots"][0])
    snapshot.update(snapshot_identity_id=snapshot_id, snapshot_key=deterministic_hash_key(
        {"acquisition": acquisition_id, "content": content_id}, key_type="snapshot"),
        acquisition_event_id=acquisition_id, content_identity_id=content_id)
    bundle["snapshots"].append(snapshot)
    reference = copy.deepcopy(bundle["evidence_references"][0])
    reference.update(evidence_reference_id=evidence_id, source_identity_id=source_id,
                     acquisition_event_id=acquisition_id, snapshot_identity_id=snapshot_id,
                     content_identity_id=content_id, locator={"kind": "uri", "value": REPO_URL})
    bundle["evidence_references"].append(reference)
    for observation in bundle["observations"]:
        if observation.get("subject_ref") == CANDIDATE:
            observation["evidence_references"] = [evidence_id]
            observation["provenance"] = {"source_identity_id": source_id, "acquisition_event_id": acquisition_id,
                                          "snapshot_identity_id": snapshot_id, "content_identity_id": content_id,
                                          "locator": {"kind": "uri", "value": REPO_URL}}
    return bundle


class DebianAuthorityTests(unittest.TestCase):
    def test_online_failure_reasons_do_not_verify_relation(self):
        produced = self._produce()
        relation = next(item for item in produced["fact_registry"]["relations"] if item["predicate"] == "candidate.corrects")
        authority = DebianSecurityTrackerAuthority(allowed_urls=(URL,))
        with patch.object(authority_module, "build_opener", side_effect=OSError("unreachable")):
            self.assertFalse(authority("relation", relation, produced))
            self.assertEqual("NETWORK_ERROR", authority.failure_reason)
            view = resolve_evidence(produced, authority=build_host_authority(produced))
            self.assertEqual("UNVERIFIED", view.relation_diagnostic("candidate.corrects")["status"])
            self.assertEqual("NETWORK_ERROR", view.relation_diagnostic("candidate.corrects")["reason"])
        authority = DebianSecurityTrackerAuthority(allowed_urls=(URL,))
        with patch.object(authority_module, "build_opener", return_value=_Opener(HTML + b"changed")):
            self.assertFalse(authority("relation", relation, produced))
            self.assertEqual("DIGEST_MISMATCH", authority.failure_reason)
        authority = DebianSecurityTrackerAuthority(allowed_urls=())
        self.assertFalse(authority("relation", relation, produced))
        self.assertEqual("UNTRUSTED_SOURCE", authority.failure_reason)
        changed = copy.deepcopy(produced)
        raw = HTML.replace(b">3.1<", b">3.3<")
        changed["contents"][-1]["digest"]["value"] = hashlib.sha256(raw).hexdigest()
        changed["contents"][-1]["byte_length"] = len(raw)
        authority = DebianSecurityTrackerAuthority(allowed_urls=(URL,))
        with patch.object(authority_module, "build_opener", return_value=_Opener(raw)):
            self.assertFalse(authority("relation", relation, changed))
            self.assertEqual("NOT_FOUND", authority.failure_reason)

    def test_fixed_threshold_uses_debian_version_order_and_release(self):
        from standalone_patch_assist.assembler.authority import _advisory_matches
        bundle = _bundle()
        candidate = next(item for item in bundle["identities"]["candidates"] if item["candidate_id"] == CANDIDATE)
        for version, expected in (("3.0", False), ("3.1", True), ("3.2", True)):
            self.assertEqual(expected, _advisory_matches(HTML.decode(), bundle,
                             {**candidate, "version": version}, "CVE-2099-0001", "openssl"), version)
        self.assertFalse(_advisory_matches(HTML.decode().replace("bookworm", "stretch"), bundle,
                         candidate, "CVE-2099-0001", "openssl"))
        self.assertFalse(_advisory_matches(HTML.decode(), bundle, candidate, "CVE-2099-0001", "other-source"))

    def _produce(self, raw=HTML, bundle=None):
        with patch.object(authority_module, "build_opener", return_value=_Opener(raw)), patch.object(
                producer_module, "build_opener", return_value=_Opener(raw)):
            return produce_debian_candidate_correction(
                bundle if bundle is not None else _bundle(),
                URL,
                candidate_id=CANDIDATE,
                finding_id=FINDING,
            )

    def _verify(self, bundle, record, kind, raw=HTML):
        with patch.object(authority_module, "build_opener", return_value=_Opener(raw)):
            authority = DebianSecurityTrackerAuthority(
                allowed_hosts=("security-tracker.debian.org",),
                allowed_urls=(URL,),
            )
            return authority(kind, record, bundle)

    def test_producer_derives_generic_cve_and_appends_verified_relation(self):
        produced = self._produce()
        self.assertTrue(validate_bundle(produced).valid)
        observations = [
            item for item in produced["observations"]
            if item.get("predicate") == "vulnerability.id"
            and item.get("subject_ref") == FINDING
            and item.get("provenance", {}).get("locator", {}).get("value") == URL
        ]
        self.assertEqual(1, len(observations))
        self.assertEqual("CVE-2099-0001", observations[0]["value"]["value"])
        relation = next(
            item for item in produced["fact_registry"]["relations"]
            if item.get("predicate") == "candidate.corrects"
        )
        self.assertEqual(CANDIDATE, relation["subject"]["identity_id"])
        self.assertEqual(FINDING, relation["object"]["identity_id"])
        self.assertEqual("debian-security-tracker-v1", relation["verification"]["method"])

    def test_authority_accepts_generic_advisory_and_rejects_content_mismatches(self):
        produced = self._produce()
        source = next(item for item in produced["sources"]
                      if item.get("locator", {}).get("value") == URL)
        relation = next(
            item for item in produced["fact_registry"]["relations"]
            if item.get("predicate") == "candidate.corrects"
        )
        self.assertTrue(self._verify(produced, source, "source"))
        self.assertTrue(self._verify(produced, relation, "relation"))
        wrong_documents = (
            HTML.replace(b"CVE-2099-0001", b"CVE-2099-0002"),
            HTML.replace(b">openssl<", b">curl<"),
            HTML.replace(b">3.1<", b">3.3<"),
            HTML.replace(b">bookworm<", b">jessie<"),
        )
        for raw in wrong_documents:
            self.assertFalse(self._verify(produced, relation, "relation", raw))

    def test_authority_rejects_broken_contract_identity_provenance_and_digest(self):
        produced = self._produce()
        relation = next(
            item for item in produced["fact_registry"]["relations"]
            if item.get("predicate") == "candidate.corrects"
        )
        mutations = []
        wrong = copy.deepcopy(produced)
        wrong["contents"][-1]["digest"]["value"] = "0" * 64
        mutations.append(("digest", wrong, relation))

        wrong = copy.deepcopy(produced)
        changed = copy.deepcopy(relation)
        changed["subject"], changed["object"] = changed["object"], changed["subject"]
        mutations.append(("endpoints", wrong, changed))

        wrong = copy.deepcopy(produced)
        changed = copy.deepcopy(relation)
        changed["provenance"]["acquisition_event_id"] = "00000000-0000-4000-8000-000000000091"
        mutations.append(("provenance", wrong, changed))

        wrong = copy.deepcopy(produced)
        changed = copy.deepcopy(relation)
        changed["evidence_reference_ids"] = []
        mutations.append(("evidence", wrong, changed))

        wrong = copy.deepcopy(produced)
        changed = copy.deepcopy(relation)
        changed["verification"]["method"] = "other-method"
        mutations.append(("method", wrong, changed))

        wrong = copy.deepcopy(produced)
        finding = next(item for item in wrong["identities"]["subjects"]
                       if item.get("subject_id") == FINDING)
        changed_form = json.dumps({"kind": "finding", "pkg_uid": "pkg-uid-1"})
        finding["identity_key"]["canonical_form"] = changed_form
        finding["identity_key"]["digest"]["value"] = hashlib.sha256(changed_form.encode()).hexdigest()
        mutations.append(("finding-identity", wrong, relation))

        for name, bundle, record in mutations:
            self.assertFalse(self._verify(bundle, record, "relation"), name)

    def test_compatibility_authority_checks_contract_provenance_and_digest(self):
        metadata = b"Package: openssl\nVersion: 3.2\nArchitecture: amd64\nDepends: libc6\n\n"
        url = "https://snapshot.debian.org/file/example"
        source_id, acquisition_id, snapshot_id, content_id, evidence_id = [
            f"00000000-0000-4000-8000-{index:012d}" for index in range(301, 306)
        ]
        candidate_id = "00000000-0000-4000-8000-000000000306"
        component_id = "00000000-0000-4000-8000-000000000307"
        digest = hashlib.sha256(metadata).hexdigest()
        bundle = {
            "sources": [{"source_identity_id": source_id, "locator": {"kind": "uri", "value": url}}],
            "acquisitions": [{"acquisition_event_id": acquisition_id, "source_identity_id": source_id, "status": "succeeded"}],
            "contents": [{"content_identity_id": content_id, "digest": {"algorithm": "sha256", "value": digest}, "byte_length": len(metadata)}],
            "evidence_references": [{
                "evidence_reference_id": evidence_id, "source_identity_id": source_id,
                "acquisition_event_id": acquisition_id, "snapshot_identity_id": snapshot_id,
                "content_identity_id": content_id, "locator": {"kind": "uri", "value": url},
            }],
            "identities": {
                "candidates": [{
                    "candidate_id": candidate_id, "name": "openssl", "version": "3.2",
                    "purl": "pkg:deb/debian/openssl@3.2?arch=amd64&distro=debian-12",
                }],
                "subjects": [{
                    "subject_id": component_id, "subject_kind": "component",
                    "identity_key": {"canonical_form": json.dumps({
                        "ecosystem": "debian", "name": "openssl", "version": "3.1.4",
                    })},
                }],
            },
            "observations": [
                {"predicate": "target.architecture", "value": {"value": "amd64"}},
                {"predicate": "target.os.version", "value": {"value": "12"}},
            ],
        }
        relation = {
            "predicate": "candidate.compatible",
            "subject": {"identity_kind": "candidate", "identity_id": candidate_id},
            "object": {"identity_kind": "component", "identity_id": component_id},
            "evidence_reference_ids": [evidence_id],
            "origin_attempt_id": "00000000-0000-4000-8000-000000000308",
            "provenance": {"source_identity_id": source_id, "acquisition_event_id": acquisition_id},
            "verification": {"status": "VERIFIED", "method": "debian-package-metadata-v1"},
        }

        def verify(record, changed_bundle, raw=metadata):
            with patch.object(authority_module, "build_opener", return_value=_Opener(raw)):
                authority = DebianPackageCompatibilityAuthority(
                    allowed_hosts=("snapshot.debian.org",),
                    allowed_urls=(url,),
                )
                return authority("relation", record, changed_bundle)

        self.assertTrue(verify(relation, bundle))
        self.assertFalse(verify(relation, bundle, metadata.replace(b"Version: 3.2", b"Version: 3.3")))
        wrong = copy.deepcopy(bundle)
        wrong["contents"][0]["digest"]["value"] = "0" * 64
        self.assertFalse(verify(relation, wrong))
        wrong = copy.deepcopy(bundle)
        changed = copy.deepcopy(relation)
        changed["provenance"]["acquisition_event_id"] = "00000000-0000-4000-8000-000000000309"
        self.assertFalse(verify(changed, wrong))
        wrong = copy.deepcopy(bundle)
        changed = copy.deepcopy(relation)
        changed["verification"]["method"] = "other-method"
        self.assertFalse(verify(changed, wrong))
        wrong = copy.deepcopy(bundle)
        changed = copy.deepcopy(relation)
        changed["subject"], changed["object"] = changed["object"], changed["subject"]
        self.assertFalse(verify(changed, wrong))

    def test_producer_rejects_missing_identity_before_network_fetch(self):
        bundle = _bundle()
        finding = next(item for item in bundle["identities"]["subjects"]
                       if item.get("subject_id") == FINDING)
        changed_form = json.dumps({"kind": "finding", "pkg_uid": "pkg-uid-1"})
        finding["identity_key"]["canonical_form"] = changed_form
        finding["identity_key"]["digest"]["value"] = hashlib.sha256(changed_form.encode()).hexdigest()
        with patch.object(producer_module, "build_opener", side_effect=AssertionError("network fetch attempted")):
            with self.assertRaises(ValueError):
                produce_debian_candidate_correction(
                    bundle,
                    URL,
                    candidate_id=CANDIDATE,
                    finding_id=FINDING,
                )


if __name__ == "__main__":
    unittest.main()
