import unittest

from standalone_evidence_collector.serialization import bundle_digest, canonical_bytes, with_bundle_digest
from standalone_evidence_collector.validation import (
    deterministic_typed_hash,
    is_typed_hash,
    is_uuid_v4,
    validate_fact_registry,
    validate_request_scheduler_budget_alignment,
    validate_source_acquisition_snapshot_content,
    validate_typed_prerequisites,
    validate_timeout_and_superseded_rejection,
)


SOURCE = "00000000-0000-4000-8000-000000000001"
ACQUISITION = "00000000-0000-4000-8000-000000000002"
SNAPSHOT = "00000000-0000-4000-8000-000000000003"
CONTENT = "00000000-0000-4000-8000-000000000004"
ATTEMPT = "00000000-0000-4000-8000-000000000005"
SUBJECT = "00000000-0000-4000-8000-000000000006"


class RuntimeArtifactTests(unittest.TestCase):
    def test_canonical_digest_ignores_existing_digest_and_mapping_order(self):
        first = {"z": 1, "a": [True, "ไทย"]}
        second = {"a": [True, "ไทย"], "z": 1, "bundle_digest": "bundle:sha256:" + "0" * 64}
        self.assertEqual(canonical_bytes(first), canonical_bytes({"a": [True, "ไทย"], "z": 1}))
        self.assertEqual(bundle_digest(first), bundle_digest(second))
        self.assertEqual(with_bundle_digest(first)["bundle_digest"], bundle_digest(first))

    def test_typed_identity_primitives_are_strict(self):
        self.assertTrue(is_uuid_v4(SOURCE))
        self.assertFalse(is_uuid_v4("abcdefab-cdef-4abc-8def-abcdefabcdef".upper()))
        key = deterministic_typed_hash({"package": "demo", "version": "1"}, namespace="candidate")
        self.assertTrue(is_typed_hash(key, namespace="candidate"))
        self.assertFalse(is_typed_hash(key, namespace="resource"))

    def test_source_chain_and_partial_fact_are_accepted(self):
        bundle = {
            "sources": [{"source_id": SOURCE}],
            "acquisitions": [{"acquisition_id": ACQUISITION, "source_id": SOURCE, "attempt_id": ATTEMPT}],
            "snapshots": [{
                "snapshot_id": SNAPSHOT,
                "acquisition_id": ACQUISITION,
                "content_ref": CONTENT,
                "content_identity": {"algorithm": "SHA256", "digest": "a" * 64, "byte_length": 1},
            }],
            "contents": [{"content_id": CONTENT}],
            "attempt_history": [{"attempt_id": ATTEMPT, "status": "PARTIAL", "fact_publication": "ACCEPTED"}],
            "subjects": [{"subject_id": SUBJECT, "subject_type": "PACKAGE"}],
            "fact_registry": {"predicates": [{"predicate": "package.version", "subject_type": "PACKAGE", "value_type": "STRING", "cardinality": "ONE"}]},
            "facts": [{"subject_ref": SUBJECT, "predicate": "package.version", "value": "1.0", "value_type": "STRING", "origin_attempt_id": ATTEMPT}],
        }
        self.assertTrue(validate_source_acquisition_snapshot_content(bundle))
        self.assertTrue(validate_fact_registry(bundle))

    def test_timeout_facts_and_budget_overrun_are_rejected(self):
        bundle = {
            "attempt_history": [{"attempt_id": ATTEMPT, "status": "TIMEOUT", "fact_publication": "REJECTED"}],
            "facts": [{"predicate": "x", "subject_ref": SUBJECT, "origin_attempt_id": ATTEMPT}],
            "request": {"limits": {"timeout_ms": 2000, "max_concurrency": 3}},
            "scheduler": {"budget": {"task_timeout_ms": 1000, "max_workers": 2}},
        }
        self.assertFalse(validate_timeout_and_superseded_rejection(bundle))
        self.assertFalse(validate_request_scheduler_budget_alignment(bundle))

    def test_resource_prerequisite_type_only_matches_available_resource(self):
        bundle = {
            "identities": {"resources": [{"resource_id": CONTENT, "resource_type": "file"}]},
            "request": {"task_definitions": [{
                "task_definition_id": ATTEMPT,
                "prerequisites": [{"kind": "resource", "resource_type": "file"}],
            }]},
        }
        self.assertTrue(validate_typed_prerequisites(bundle))

    def test_resource_prerequisite_checks_id_and_type_when_id_is_present(self):
        base = {
            "identities": {"resources": [{"resource_id": CONTENT, "resource_type": "file"}]},
            "request": {"task_definitions": [{"task_definition_id": ATTEMPT, "prerequisites": []}]},
        }
        matching = dict(base)
        matching["request"] = {"task_definitions": [{
            "task_definition_id": ATTEMPT,
            "prerequisites": [{"kind": "resource", "resource_id": CONTENT, "resource_type": "file"}],
        }]}
        self.assertTrue(validate_typed_prerequisites(matching))

        mismatched_type = dict(base)
        mismatched_type["request"] = {"task_definitions": [{
            "task_definition_id": ATTEMPT,
            "prerequisites": [{"kind": "resource", "resource_id": CONTENT, "resource_type": "directory"}],
        }]}
        result = validate_typed_prerequisites(mismatched_type)
        self.assertFalse(result)
        self.assertIn("RESOURCE_TYPE_MISMATCH", result.codes())

        mismatched_id = dict(base)
        mismatched_id["request"] = {"task_definitions": [{
            "task_definition_id": ATTEMPT,
            "prerequisites": [{"kind": "resource", "resource_id": "00000000-0000-4000-8000-000000000099", "resource_type": "file"}],
        }]}
        result = validate_typed_prerequisites(mismatched_id)
        self.assertFalse(result)
        self.assertIn("UNKNOWN_RESOURCE", result.codes())


if __name__ == "__main__":
    unittest.main()
