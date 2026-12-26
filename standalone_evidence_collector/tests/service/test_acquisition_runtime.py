import unittest

from standalone_evidence_collector.identity import IdentityRegistry
from standalone_evidence_collector.providers.adapters.component_identity import ComponentIdentityAdapter
from standalone_evidence_collector.service.acquisition_runtime import (
    _component_records,
    _debian_repository_metadata,
    _identity_refs,
    _lineage_from_source,
)


class AcquisitionIdentityBindingTests(unittest.TestCase):
    def test_fixed_candidate_is_not_installed_component(self):
        registry = IdentityRegistry()
        component = {
            "name": "openjdk-8-jre-headless",
            "version": "8u141-b15-1~deb9u1",
            "ecosystem": "deb",
            "namespace": "debian",
            "purl": "pkg:deb/debian/openjdk-8-jre-headless@8u141-b15-1~deb9u1?arch=amd64",
            "location": "/usr/lib/jvm",
        }
        installed = _identity_refs(registry, component, "00000000-0000-4000-8000-000000000001")
        fixed = _identity_refs(registry, component, "00000000-0000-4000-8000-000000000001", "8u292-b10-0+deb9u1")
        self.assertNotEqual(installed["candidate_ref"]["candidate_id"], fixed["candidate_ref"]["candidate_id"])
        candidates = {item["candidate_id"]: item for item in registry.records()["candidates"]}
        self.assertEqual("8u141-b15-1~deb9u1", candidates[installed["candidate_ref"]["candidate_id"]]["version"])
        self.assertEqual("8u292-b10-0+deb9u1", candidates[fixed["candidate_ref"]["candidate_id"]]["version"])
        self.assertIn("@8u292-b10-0+deb9u1", candidates[fixed["candidate_ref"]["candidate_id"]]["purl"])

    def test_component_records_keep_purl_spelling_and_adapter_accepts_alias(self):
        registry = IdentityRegistry()
        component = {
            "name": "openssl",
            "version": "3.2",
            "ecosystem": "deb",
            "namespace": "debian",
            "purl": "pkg:deb/debian/openssl@3.2?arch=amd64&distro=debian-12",
        }
        provenance = {
            "source_identity_id": "00000000-0000-4000-8000-000000000021",
            "acquisition_event_id": "00000000-0000-4000-8000-000000000022",
            "snapshot_identity_id": "00000000-0000-4000-8000-000000000023",
            "content_identity_id": "00000000-0000-4000-8000-000000000024",
            "locator": {"kind": "file_path", "value": "/report.json"},
            "observed_at": "2026-12-06T00:00:01Z",
        }
        records, refs = _component_records(
            registry,
            [component],
            provenance,
            "00000000-0000-4000-8000-000000000025",
        )
        self.assertEqual("deb", records[0]["ecosystem"])
        adapted = ComponentIdentityAdapter().adapt(records, attempt_id="00000000-0000-4000-8000-000000000013")
        self.assertEqual("debian", adapted.identities[0].material["ecosystem"])
        self.assertEqual(records[0]["component_subject_id"], adapted.identities[0].subject_ref)
        self.assertEqual(refs[0]["subject"]["subject_id"], adapted.identities[0].subject_ref)

    def test_missing_content_digest_is_not_replaced_by_descriptor_digest(self):
        self.assertIsNone(_lineage_from_source(
            {
                "source_identity_id": "00000000-0000-4000-8000-000000000010",
                "acquisition_event_id": "00000000-0000-4000-8000-000000000011",
                "snapshot_identity_id": "00000000-0000-4000-8000-000000000012",
                "content_identity_id": "00000000-0000-4000-8000-000000000013",
                "locator": {"kind": "uri", "value": "https://snapshot.debian.org/file/x"},
                "descriptor_sha256": "a" * 64,
                "size_bytes": 1,
            },
            request_id="00000000-0000-4000-8000-000000000014",
            observed_at="2026-12-21T00:00:00Z",
            provider_name="package-acquisition",
        ))

    def test_debian_repository_metadata_requires_exact_target_context(self):
        policy = {
            "debian_repository_metadata": {
                "distribution": "debian",
                "release": "9.1",
                "architecture": "amd64",
                "urls": ["https://snapshot.debian.org/file/packages"],
            }
        }
        target = {"architecture": "amd64", "os": {"Family": "debian", "Name": "9.1"}}
        self.assertEqual(
            (("https://snapshot.debian.org/file/packages",), ()),
            _debian_repository_metadata(policy, target),
        )
        mismatch = dict(target, architecture="arm64")
        self.assertEqual(((), ("Debian repository metadata context does not match target distribution, release, or architecture",)), _debian_repository_metadata(policy, mismatch))


if __name__ == "__main__":
    unittest.main()
