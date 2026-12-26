import unittest
import math
import hashlib
import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from standalone_evidence_collector.identity import (
    IMAGE_IDENTITY_FIELDS,
    IdentityConflictError,
    IdentityRegistry,
    InvalidIdentityError,
    UnknownIdentityError,
    deterministic_identity_key,
    image_identity_fields,
)
from standalone_evidence_collector.serialization import canonical_bytes
from standalone_evidence_collector.validation import deterministic_hash_key, is_typed_hash, is_uuid_v4


class IdentityRegistryTests(unittest.TestCase):
    def test_image_identity_fields_are_typed_and_not_interchangeable(self):
        self.assertEqual(
            {"local_image_id": "sha256:" + "a" * 64, "registry_index_digest": "sha256:" + "a" * 64},
            image_identity_fields(
                {
                    "image_id": "sha256:" + "a" * 64,
                    "registry_index_digest": "sha256:" + "a" * 64,
                }
            ),
        )
        self.assertIn("trivy_artifact_id", IMAGE_IDENTITY_FIELDS)
        self.assertNotEqual(
            image_identity_fields({"local_image_id": "sha256:" + "a" * 64}),
            image_identity_fields({"registry_manifest_digest": "sha256:" + "a" * 64}),
        )

    def test_deterministic_keys_are_typed_and_order_independent(self):
        left = deterministic_identity_key({"purl": "pkg:apk/alpine/openssl@3.1.4", "name": "openssl"}, key_type="candidate")
        right = deterministic_identity_key({"name": "openssl", "purl": "pkg:apk/alpine/openssl@3.1.4"}, key_type="candidate")
        self.assertEqual(left, right)
        self.assertEqual("candidate", left["key_type"])
        self.assertTrue(is_typed_hash(left, namespace="candidate"))

    def test_proposal_does_not_merge_until_explicit_binding(self):
        registry = IdentityRegistry()
        confirmed = registry.register_subject("component", {"purl": "pkg:apk/alpine/openssl@3.1.4"}, display_name="openssl")
        proposal = registry.propose_subject(
            "component", {"purl": "pkg:apk/alpine/openssl@3.1.4"}, identity={"purl": "pkg:apk/alpine/openssl@3.1.4"}
        )
        self.assertIn("discovery_ref", proposal)
        self.assertNotIn("subject_id", proposal)
        self.assertEqual(1, len(registry.records()["subjects"]))
        bound = registry.bind_subject(proposal, confirmed["subject_id"])
        self.assertEqual(confirmed["subject_id"], bound["subject_id"])
        self.assertEqual(1, len(registry.records()["subjects"]))
        self.assertEqual(confirmed["subject_id"], registry.subject_for_discovery(proposal["discovery_ref"])["subject_id"])

    def test_finding_proposal_is_contract_shaped_and_isolated(self):
        registry = IdentityRegistry()
        proposal = registry.propose_subject("finding", {"cve": "CVE-2026-0001"})
        self.assertEqual("finding", proposal["subject_kind"])
        self.assertEqual({"discovery_ref", "subject_kind", "attributes"}, set(proposal))
        self.assertNotIn("subject_id", proposal)
        self.assertEqual([], registry.records()["subjects"])

    def test_conflicting_binding_is_rejected(self):
        registry = IdentityRegistry()
        proposal = registry.propose_subject("component", {"purl": "pkg:apk/alpine/openssl@3.1.4"})
        other = registry.register_subject("component", {"purl": "pkg:apk/alpine/curl@8.5.0"})
        with self.assertRaises(IdentityConflictError):
            registry.bind_subject(proposal, other["subject_id"])

    def test_candidate_resource_linking_and_lookup(self):
        registry = IdentityRegistry()
        candidate = registry.register_candidate(
            "package", "openssl", identity={"purl": "pkg:apk/alpine/openssl@3.1.4"}, purl="pkg:apk/alpine/openssl@3.1.4"
        )
        resource = registry.register_resource("file", {"kind": "file_path", "value": "/tmp/trivy.json"})
        linked = registry.link_resource(resource["resource_id"], candidate["candidate_id"])
        self.assertEqual(candidate["candidate_id"], linked["candidate_id"])
        self.assertEqual(candidate, registry.find_candidate(candidate["candidate_key"]))
        self.assertEqual(linked, registry.find_resource(resource["resource_key"]))
        self.assertEqual((linked,), registry.resources_for_candidate(candidate["candidate_id"]))
        self.assertTrue(is_uuid_v4(candidate["candidate_id"]))
        self.assertTrue(is_uuid_v4(resource["resource_id"]))

    def test_duplicate_candidate_and_conflicting_resource_link_are_rejected(self):
        registry = IdentityRegistry()
        first = registry.register_candidate("package", "openssl", identity={"purl": "pkg:apk/alpine/openssl@3.1.4"})
        with self.assertRaises(IdentityConflictError):
            registry.register_candidate("package", "openssl", identity={"purl": "pkg:apk/alpine/openssl@3.1.4"})
        second = registry.register_candidate("package", "curl", identity={"purl": "pkg:apk/alpine/curl@8.5.0"})
        resource = registry.register_resource("file", {"kind": "file_path", "value": "/tmp/a"}, candidate_id=first["candidate_id"])
        with self.assertRaises(IdentityConflictError):
            registry.link_resource(resource["resource_id"], second["candidate_id"])
        with self.assertRaises(UnknownIdentityError):
            registry.resources_for_candidate("00000000-0000-4000-8000-000000000001")

    def test_candidate_fields_are_schema_limited_and_key_uses_merged_identity(self):
        registry = IdentityRegistry()
        record = registry.register_candidate(
            "package",
            "openssl",
            identity={"purl": "pkg:apk/alpine/openssl@3.1.4"},
            purl="pkg:apk/alpine/openssl@3.1.4",
        )
        self.assertEqual("pkg:apk/alpine/openssl@3.1.4", record["purl"])
        self.assertEqual(
            deterministic_identity_key({"purl": "pkg:apk/alpine/openssl@3.1.4"}, key_type="candidate"),
            record["candidate_key"],
        )
        definitions = json.loads(
            (Path(__file__).parents[2] / "contracts" / "v1" / "definitions.schema.json").read_text(encoding="utf-8")
        )
        validator = Draft202012Validator(
            {"$ref": f"{definitions['$id']}#/$defs/CandidateIdentity"},
            registry=Registry().with_resources([(definitions["$id"], Resource.from_contents(definitions))]),
            format_checker=FormatChecker(),
        )
        self.assertFalse(list(validator.iter_errors(record)))
        with self.assertRaises(InvalidIdentityError):
            registry.register_candidate("package", "openssl", license="Apache-2.0")
        with self.assertRaises(InvalidIdentityError):
            registry.register_candidate("package", "openssl")
        with self.assertRaises(IdentityConflictError):
            registry.register_candidate(
                "package",
                "openssl",
                identity={"purl": "pkg:apk/alpine/openssl@3.1.4"},
                purl="pkg:apk/alpine/curl@8.5.0",
            )

    def test_deterministic_hash_key_rejects_non_canonical_values(self):
        for value in (
            {"value": math.nan},
            {"value": math.inf},
            {"value": -math.inf},
            {1: "non-string key"},
            {"value": object()},
        ):
            with self.assertRaises(TypeError):
                deterministic_hash_key(value, key_type="candidate")

        value = {"b": 2, "a": 1}
        key = deterministic_hash_key(value, key_type="candidate")
        encoded = canonical_bytes(value)
        self.assertEqual(encoded.decode("utf-8"), key["canonical_form"])
        self.assertEqual(hashlib.sha256(encoded).hexdigest(), key["digest"]["value"])


if __name__ == "__main__":
    unittest.main()
