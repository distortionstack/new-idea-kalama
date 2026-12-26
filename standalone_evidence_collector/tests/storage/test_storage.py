import hashlib
from pathlib import Path
import unittest
from unittest.mock import patch

from standalone_evidence_collector.storage import (
    ContentAddressedStore,
    DigestMismatchError,
    EvidenceStore,
    ReferenceIntegrityError,
)


SOURCE = "00000000-0000-4000-8000-000000000001"
ACQUISITION = "00000000-0000-4000-8000-000000000002"
CONTENT = "00000000-0000-4000-8000-000000000003"
SNAPSHOT = "00000000-0000-4000-8000-000000000004"
EVIDENCE = "00000000-0000-4000-8000-000000000005"
TASK = "00000000-0000-4000-8000-000000000006"
ATTEMPT_ONE = "00000000-0000-4000-8000-000000000007"
ATTEMPT_TWO = "00000000-0000-4000-8000-000000000008"


def source_record():
    return {
        "source_identity_id": SOURCE,
        "source_key": {"key_type": "source", "canonical_form": "source", "digest": {"algorithm": "sha256", "encoding": "hex", "value": "a" * 64}},
        "source_type": "local_file",
        "authority": "test",
        "locator": {"kind": "file_path", "value": "/tmp/source"},
        "trust": "trusted",
    }


def acquisition_record():
    return {
        "acquisition_event_id": ACQUISITION,
        "request_id": "00000000-0000-4000-8000-000000000009",
        "source_identity_id": SOURCE,
        "method": "read",
        "started_at": "2026-12-06T00:00:00Z",
        "status": "succeeded",
    }


class StorageTests(unittest.TestCase):
    def test_round_trip_metadata_and_content(self):
        from tempfile import TemporaryDirectory

        data = b"evidence"
        digest = hashlib.sha256(data).hexdigest()
        content = {
            "content_identity_id": CONTENT,
            "content_key": {"key_type": "content", "canonical_form": digest, "digest": {"algorithm": "sha256", "encoding": "hex", "value": digest}},
            "digest": {"algorithm": "sha256", "encoding": "hex", "value": digest},
            "byte_length": len(data),
            "media_type": "application/octet-stream",
        }
        with TemporaryDirectory() as directory:
            with EvidenceStore(Path(directory) / "metadata.sqlite3") as store:
                store.put_source(source_record())
                store.put_acquisition(acquisition_record())
                store.put_content(content, data)
                store.put_snapshot({
                    "snapshot_identity_id": SNAPSHOT,
                    "snapshot_key": {"key_type": "snapshot", "canonical_form": "snapshot", "digest": {"algorithm": "sha256", "encoding": "hex", "value": "b" * 64}},
                    "acquisition_event_id": ACQUISITION,
                    "content_identity_id": CONTENT,
                    "captured_at": "2026-12-06T00:00:01Z",
                    "snapshot_type": "raw",
                })
                store.put_evidence_reference({
                    "evidence_reference_id": EVIDENCE,
                    "source_identity_id": SOURCE,
                    "acquisition_event_id": ACQUISITION,
                    "snapshot_identity_id": SNAPSHOT,
                    "content_identity_id": CONTENT,
                    "locator": {"kind": "file_path", "value": "/tmp/source"},
                })
                self.assertEqual(content, store.get_content(CONTENT))
                self.assertEqual(SNAPSHOT, store.get_snapshot(SNAPSHOT)["snapshot_identity_id"])
                self.assertEqual(EVIDENCE, store.get_evidence_reference(EVIDENCE)["evidence_reference_id"])
                self.assertEqual(data, store.read_content(CONTENT))
                self.assertEqual(data, store.content_path(CONTENT).read_bytes())

    def test_content_deduplicates_by_digest(self):
        from tempfile import TemporaryDirectory

        data = b"same bytes"
        digest = hashlib.sha256(data).hexdigest()
        with TemporaryDirectory() as directory:
            files = ContentAddressedStore(Path(directory) / "files")
            first = files.put(data, digest)
            second = files.put(data, {"algorithm": "sha256", "encoding": "hex", "value": digest})
            self.assertEqual(first, second)
            self.assertEqual([first.path], list((Path(directory) / "files").rglob(digest)))

    def test_digest_mismatch_is_rejected(self):
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as directory:
            store = ContentAddressedStore(directory)
            with self.assertRaises(DigestMismatchError):
                store.put(b"actual", "0" * 64)
            self.assertEqual([], list(Path(directory).rglob("*")))

    def test_publication_failure_leaves_no_partial_file(self):
        from tempfile import TemporaryDirectory

        data = b"atomic"
        digest = hashlib.sha256(data).hexdigest()
        with TemporaryDirectory() as directory:
            store = ContentAddressedStore(directory)
            with patch("standalone_evidence_collector.storage.content.os.replace", side_effect=OSError("stop")):
                with self.assertRaises(OSError):
                    store.put(data, digest)
            self.assertFalse(list(Path(directory).rglob(".content-*")))
            self.assertFalse(store.path_for(digest).exists())

    def test_metadata_insert_failure_cleans_only_new_content(self):
        from tempfile import TemporaryDirectory

        def content(identity, data):
            digest = hashlib.sha256(data).hexdigest()
            return {
                "content_identity_id": identity,
                "content_key": {"key_type": "content", "canonical_form": digest, "digest": {"algorithm": "sha256", "encoding": "hex", "value": digest}},
                "digest": {"algorithm": "sha256", "encoding": "hex", "value": digest},
                "byte_length": len(data),
                "media_type": "application/octet-stream",
            }

        with TemporaryDirectory() as directory:
            with EvidenceStore(Path(directory) / "metadata.sqlite3") as store:
                store._connection.execute(
                    "CREATE TRIGGER reject_content BEFORE INSERT ON contents "
                    "BEGIN SELECT RAISE(ABORT, 'injected metadata failure'); END;"
                )
                fresh = content("00000000-0000-4000-8000-000000000012", b"fresh")
                with self.assertRaises(ReferenceIntegrityError):
                    store.put_content(fresh, b"fresh")
                self.assertFalse(store.content_store.path_for(fresh["digest"]).exists())

                shared_data = b"shared"
                shared = content("00000000-0000-4000-8000-000000000013", shared_data)
                shared_path = store.content_store.put(shared_data, shared["digest"]).path
                with self.assertRaises(ReferenceIntegrityError):
                    store.put_content(shared, shared_data)
                self.assertTrue(shared_path.exists())

    def test_metadata_preparation_failure_cleans_new_content(self):
        from tempfile import TemporaryDirectory

        data = b"canonical failure"
        digest = hashlib.sha256(data).hexdigest()
        content = {
            "content_identity_id": "00000000-0000-4000-8000-000000000015",
            "content_key": {"key_type": "content", "canonical_form": digest, "digest": {"algorithm": "sha256", "encoding": "hex", "value": digest}},
            "digest": {"algorithm": "sha256", "encoding": "hex", "value": digest},
            "byte_length": len(data),
            "media_type": "application/octet-stream",
        }
        with TemporaryDirectory() as directory:
            with EvidenceStore(Path(directory) / "metadata.sqlite3") as store:
                with patch(
                    "standalone_evidence_collector.storage.sqlite.canonical_json",
                    side_effect=TypeError("injected metadata preparation failure"),
                ):
                    with self.assertRaises(TypeError):
                        store.put_content(content, data)
                self.assertFalse(store.content_store.path_for(content["digest"]).exists())

    def test_metadata_identifiers_must_be_uuid_v4(self):
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as directory:
            with EvidenceStore(Path(directory) / "metadata.sqlite3") as store:
                invalid_source = source_record()
                invalid_source["source_identity_id"] = "not-a-uuid"
                with self.assertRaises(ValueError):
                    store.put_source(invalid_source)

                invalid_acquisition = acquisition_record()
                invalid_acquisition["request_id"] = "not-a-uuid"
                with self.assertRaises(ValueError):
                    store.put_acquisition(invalid_acquisition)

                data = b"uuid validation"
                digest = hashlib.sha256(data).hexdigest()
                invalid_content = {
                    "content_identity_id": "not-a-uuid",
                    "content_key": {"key_type": "content", "canonical_form": digest, "digest": {"algorithm": "sha256", "encoding": "hex", "value": digest}},
                    "digest": {"algorithm": "sha256", "encoding": "hex", "value": digest},
                    "byte_length": len(data),
                    "media_type": "application/octet-stream",
                }
                with self.assertRaises(ValueError):
                    store.put_content(invalid_content, data)

                task = {
                    "task_id": TASK,
                    "request_id": "not-a-uuid",
                    "task_definition_id": "00000000-0000-4000-8000-000000000010",
                    "target": {"identity_kind": "target", "identity_id": "00000000-0000-4000-8000-000000000011"},
                    "state": "PENDING",
                    "prerequisites": [],
                    "attempt_ids": [],
                    "deduplication_key": {"key_type": "task", "canonical_form": "task", "digest": {"algorithm": "sha256", "encoding": "hex", "value": "b" * 64}},
                }
                with self.assertRaises(ValueError):
                    store.put_task(task)

                valid_task = dict(task)
                valid_task["request_id"] = "00000000-0000-4000-8000-000000000009"
                store.put_task(valid_task)
                invalid_attempt = {
                    "attempt_id": "not-a-uuid",
                    "task_id": TASK,
                    "ordinal": 1,
                    "started_at": "2026-12-06T00:00:00Z",
                    "state": "FAILED",
                    "fact_publication": "REJECTED",
                }
                with self.assertRaises(ValueError):
                    store.put_attempt(invalid_attempt)

    def test_cross_task_supersession_is_rejected(self):
        from tempfile import TemporaryDirectory

        def task(task_id):
            return {
                "task_id": task_id,
                "request_id": "00000000-0000-4000-8000-000000000009",
                "task_definition_id": "00000000-0000-4000-8000-000000000010",
                "target": {"identity_kind": "target", "identity_id": "00000000-0000-4000-8000-000000000011"},
                "state": "PENDING",
                "prerequisites": [],
                "attempt_ids": [],
                "deduplication_key": {"key_type": "task", "canonical_form": task_id, "digest": {"algorithm": "sha256", "encoding": "hex", "value": "b" * 64}},
            }

        with TemporaryDirectory() as directory:
            with EvidenceStore(Path(directory) / "metadata.sqlite3") as store:
                other_task = "00000000-0000-4000-8000-000000000014"
                store.put_task(task(TASK))
                store.put_task(task(other_task))
                other_attempt = {
                    "attempt_id": ATTEMPT_TWO,
                    "task_id": other_task,
                    "ordinal": 1,
                    "started_at": "2026-12-06T00:00:00Z",
                    "state": "FAILED",
                    "fact_publication": "REJECTED",
                }
                store.put_attempt(other_attempt)
                superseding = dict(other_attempt)
                superseding.update({"attempt_id": ATTEMPT_ONE, "task_id": TASK, "superseded_by_attempt_id": ATTEMPT_TWO})
                with self.assertRaisesRegex(ReferenceIntegrityError, "different task"):
                    store.put_attempt(superseding)

    def test_task_prerequisites_are_typed_and_uuid_validated(self):
        from tempfile import TemporaryDirectory

        task = {
            "task_id": TASK,
            "request_id": "00000000-0000-4000-8000-000000000009",
            "task_definition_id": "00000000-0000-4000-8000-000000000010",
            "target": {"identity_kind": "target", "identity_id": "00000000-0000-4000-8000-000000000011"},
            "state": "PENDING",
            "prerequisites": [],
            "attempt_ids": [],
            "deduplication_key": {"key_type": "task", "canonical_form": "task", "digest": {"algorithm": "sha256", "encoding": "hex", "value": "b" * 64}},
        }
        with TemporaryDirectory() as directory:
            with EvidenceStore(Path(directory) / "metadata.sqlite3") as store:
                malformed = dict(task)
                malformed["prerequisites"] = ["not-a-mapping"]
                with self.assertRaises(ValueError):
                    store.put_task(malformed)

                invalid_task = dict(task)
                invalid_task["prerequisites"] = [{"kind": "task", "task_definition_id": "not-a-uuid"}]
                with self.assertRaises(ValueError):
                    store.put_task(invalid_task)

                invalid_resource = dict(task)
                invalid_resource["prerequisites"] = [{"kind": "resource", "resource_type": "file", "resource_id": "not-a-uuid"}]
                with self.assertRaises(ValueError):
                    store.put_task(invalid_resource)

                valid = dict(task)
                valid["prerequisites"] = [
                    {"kind": "task", "task_definition_id": "00000000-0000-4000-8000-000000000010"},
                    {"kind": "resource", "resource_type": "file"},
                ]
                store.put_task(valid)

    def test_task_attempt_history_is_preserved_and_ordered(self):
        from tempfile import TemporaryDirectory

        task = {
            "task_id": TASK,
            "request_id": "00000000-0000-4000-8000-000000000009",
            "task_definition_id": "00000000-0000-4000-8000-000000000010",
            "target": {"identity_kind": "target", "identity_id": "00000000-0000-4000-8000-000000000011"},
            "state": "PENDING",
            "prerequisites": [],
            "attempt_ids": [],
            "deduplication_key": {"key_type": "task", "canonical_form": "task", "digest": {"algorithm": "sha256", "encoding": "hex", "value": "b" * 64}},
        }
        def attempt(attempt_id, ordinal):
            return {"attempt_id": attempt_id, "task_id": TASK, "ordinal": ordinal, "started_at": "2026-12-06T00:00:00Z", "state": "FAILED", "fact_publication": "REJECTED"}

        with TemporaryDirectory() as directory:
            with EvidenceStore(Path(directory) / "metadata.sqlite3") as store:
                store.put_task(task)
                store.put_attempt(attempt(ATTEMPT_TWO, 2))
                store.put_attempt(attempt(ATTEMPT_ONE, 1))
                self.assertEqual([ATTEMPT_ONE, ATTEMPT_TWO], [item["attempt_id"] for item in store.list_attempts(TASK)])
                self.assertEqual([ATTEMPT_TWO, ATTEMPT_ONE], store.get_task(TASK)["attempt_ids"])


if __name__ == "__main__":
    unittest.main()
