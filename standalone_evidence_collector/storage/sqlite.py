"""SQLite metadata store for the standalone Evidence Collector."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import sqlite3
from threading import RLock
from typing import Any, Mapping

from standalone_evidence_collector.serialization import canonical_json
from standalone_evidence_collector.validation import validate_uuid_v4

from .content import ContentAddressedStore, ContentNotFoundError, DigestMismatchError, normalize_sha256


Record = Mapping[str, Any]


class MetadataStoreError(Exception):
    """Base error for metadata storage failures."""


class RecordConflictError(MetadataStoreError):
    """An identifier already has different immutable metadata."""


class ReferenceIntegrityError(MetadataStoreError, ValueError):
    """A record refers to missing or inconsistent metadata."""


SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS sources (
    source_identity_id TEXT PRIMARY KEY,
    record_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS acquisitions (
    acquisition_event_id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    source_identity_id TEXT NOT NULL REFERENCES sources(source_identity_id),
    record_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS contents (
    content_identity_id TEXT PRIMARY KEY,
    digest TEXT NOT NULL UNIQUE,
    byte_length INTEGER NOT NULL,
    path TEXT NOT NULL,
    record_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshots (
    snapshot_identity_id TEXT PRIMARY KEY,
    acquisition_event_id TEXT NOT NULL REFERENCES acquisitions(acquisition_event_id),
    content_identity_id TEXT NOT NULL REFERENCES contents(content_identity_id),
    parent_snapshot_identity_id TEXT REFERENCES snapshots(snapshot_identity_id),
    record_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence_references (
    evidence_reference_id TEXT PRIMARY KEY,
    source_identity_id TEXT NOT NULL REFERENCES sources(source_identity_id),
    acquisition_event_id TEXT NOT NULL REFERENCES acquisitions(acquisition_event_id),
    snapshot_identity_id TEXT NOT NULL REFERENCES snapshots(snapshot_identity_id),
    content_identity_id TEXT NOT NULL REFERENCES contents(content_identity_id),
    record_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    task_definition_id TEXT NOT NULL,
    record_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS attempts (
    attempt_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    ordinal INTEGER NOT NULL,
    superseded_by_attempt_id TEXT REFERENCES attempts(attempt_id),
    record_json TEXT NOT NULL,
    UNIQUE(task_id, ordinal)
);
CREATE INDEX IF NOT EXISTS idx_acquisitions_source ON acquisitions(source_identity_id);
CREATE INDEX IF NOT EXISTS idx_snapshots_acquisition ON snapshots(acquisition_event_id);
CREATE INDEX IF NOT EXISTS idx_evidence_snapshot ON evidence_references(snapshot_identity_id);
CREATE INDEX IF NOT EXISTS idx_attempts_task ON attempts(task_id, ordinal);
"""


TABLE_KEYS = {
    "sources": "source_identity_id",
    "acquisitions": "acquisition_event_id",
    "contents": "content_identity_id",
    "snapshots": "snapshot_identity_id",
    "evidence_references": "evidence_reference_id",
    "tasks": "task_id",
    "attempts": "attempt_id",
}


def _record(record: Record, key: str) -> dict[str, Any]:
    if not isinstance(record, Mapping):
        raise TypeError("record must be a mapping")
    value = record.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"record must contain non-empty {key}")
    validate_uuid_v4(value, field=key)
    return copy.deepcopy(dict(record))


def _uuid(value: Any, field: str) -> str:
    validate_uuid_v4(value, field=field)
    return value


def _uuid_list(value: Any, field: str) -> None:
    if not isinstance(value, list):
        raise ValueError(f"{field} must be a list")
    for index, item in enumerate(value):
        _uuid(item, f"{field}[{index}]")


class SQLiteMetadataStore:
    """Store contract-shaped records with SQLite-enforced lineage references."""

    def __init__(self, database_path: str | Path, content_root: str | Path | None = None):
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.content_store = ContentAddressedStore(
            content_root if content_root is not None else self.database_path.parent / "content"
        )
        self._lock = RLock()
        self._connection = sqlite3.connect(self.database_path)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._connection.executescript(SCHEMA)
        self._connection.commit()

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> "SQLiteMetadataStore":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _fetch(self, table: str, key: str, value: str) -> dict[str, Any] | None:
        row = self._connection.execute(
            f"SELECT record_json FROM {table} WHERE {key} = ?", (value,)
        ).fetchone()
        return json.loads(row[0]) if row else None

    def _list(self, table: str, key: str) -> list[dict[str, Any]]:
        rows = self._connection.execute(
            f"SELECT record_json FROM {table} ORDER BY {key}"
        ).fetchall()
        return [json.loads(row[0]) for row in rows]

    def _insert(self, table: str, key: str, record: Record, columns: Mapping[str, Any]) -> dict[str, Any]:
        value = _record(record, key)
        encoded = canonical_json(value)
        with self._lock:
            existing = self._fetch(table, key, value[key])
            if existing is not None:
                if canonical_json(existing) != encoded:
                    raise RecordConflictError(f"{table} record already exists with different content")
                return existing
            names = [key, *columns.keys(), "record_json"]
            params = [value[key], *columns.values(), encoded]
            placeholders = ", ".join("?" for _ in names)
            try:
                self._connection.execute(
                    f"INSERT INTO {table} ({', '.join(names)}) VALUES ({placeholders})", params
                )
                self._connection.commit()
            except sqlite3.IntegrityError as exc:
                self._connection.rollback()
                raise ReferenceIntegrityError(f"invalid reference for {table}: {exc}") from exc
            return value

    def put_source(self, source: Record) -> dict[str, Any]:
        value = _record(source, "source_identity_id")
        return self._insert("sources", "source_identity_id", value, {})

    def get_source(self, source_identity_id: str) -> dict[str, Any] | None:
        _uuid(source_identity_id, "source_identity_id")
        return self._fetch("sources", "source_identity_id", source_identity_id)

    def list_sources(self) -> list[dict[str, Any]]:
        return self._list("sources", "source_identity_id")

    def put_acquisition(self, acquisition: Record) -> dict[str, Any]:
        value = _record(acquisition, "acquisition_event_id")
        source_id = value.get("source_identity_id")
        request_id = value.get("request_id")
        if not isinstance(source_id, str) or not isinstance(request_id, str):
            raise ValueError("acquisition must contain source_identity_id and request_id")
        _uuid(source_id, "source_identity_id")
        _uuid(request_id, "request_id")
        return self._insert(
            "acquisitions", "acquisition_event_id", value,
            {"request_id": request_id, "source_identity_id": source_id},
        )

    def get_acquisition(self, acquisition_event_id: str) -> dict[str, Any] | None:
        _uuid(acquisition_event_id, "acquisition_event_id")
        return self._fetch("acquisitions", "acquisition_event_id", acquisition_event_id)

    def list_acquisitions(self) -> list[dict[str, Any]]:
        return self._list("acquisitions", "acquisition_event_id")

    def put_content(self, content: Record, data: bytes | None = None) -> dict[str, Any]:
        value = _record(content, "content_identity_id")
        digest_object = value.get("digest")
        if not isinstance(digest_object, Mapping):
            raise ValueError("content must contain a typed digest object")
        digest = normalize_sha256(digest_object)
        byte_length = value.get("byte_length")
        if not isinstance(byte_length, int) or byte_length < 0:
            raise ValueError("content byte_length must be a non-negative integer")
        with self._lock:
            existing_row = self._connection.execute(
                "SELECT content_identity_id, record_json, path FROM contents WHERE digest = ?", (digest,)
            ).fetchone()
            if existing_row is not None:
                existing = json.loads(existing_row[1])
                self.content_store.verify(digest)
                if data is not None:
                    self._verify_bytes(data, digest, byte_length)
                return existing
            if data is None:
                stored = self.content_store.verify(digest)
                if stored.byte_length != byte_length:
                    raise DigestMismatchError("stored content byte_length does not match metadata")
                path = stored.path
                published_new = False
            else:
                self._verify_bytes(data, digest, byte_length)
                published_new = not self.content_store.path_for(digest).exists()
                path = self.content_store.put(data, digest).path
            try:
                encoded = canonical_json(value)
                self._connection.execute(
                    "INSERT INTO contents (content_identity_id, digest, byte_length, path, record_json) VALUES (?, ?, ?, ?, ?)",
                    (value["content_identity_id"], digest, byte_length, str(path), encoded),
                )
                self._connection.commit()
            except Exception as exc:
                if isinstance(exc, sqlite3.Error):
                    self._connection.rollback()
                if published_new:
                    self._remove_unreferenced_content(digest, path)
                if isinstance(exc, sqlite3.Error):
                    raise ReferenceIntegrityError(f"invalid content record: {exc}") from exc
                raise
            return value

    def _remove_unreferenced_content(self, digest: str, path: Path) -> None:
        row = self._connection.execute(
            "SELECT 1 FROM contents WHERE digest = ? LIMIT 1", (digest,)
        ).fetchone()
        if row is None and path == self.content_store.path_for(digest):
            try:
                path.unlink()
            except FileNotFoundError:
                pass

    @staticmethod
    def _verify_bytes(data: bytes, digest: str, byte_length: int) -> None:
        if not isinstance(data, bytes):
            raise TypeError("content must be bytes")
        if len(data) != byte_length:
            raise DigestMismatchError("content byte_length does not match bytes")
        actual = hashlib.sha256(data).hexdigest()
        if actual != digest:
            raise DigestMismatchError(f"content digest mismatch: expected {digest}, got {actual}")

    def get_content(self, content_identity_id: str) -> dict[str, Any] | None:
        _uuid(content_identity_id, "content_identity_id")
        return self._fetch("contents", "content_identity_id", content_identity_id)

    def list_contents(self) -> list[dict[str, Any]]:
        return self._list("contents", "content_identity_id")

    def content_path(self, content_identity_id: str) -> Path:
        _uuid(content_identity_id, "content_identity_id")
        with self._lock:
            row = self._connection.execute(
                "SELECT digest FROM contents WHERE content_identity_id = ?", (content_identity_id,)
            ).fetchone()
            if row is None:
                raise ContentNotFoundError(content_identity_id)
            return self.content_store.verify(row[0]).path

    def read_content(self, content_identity_id: str) -> bytes:
        _uuid(content_identity_id, "content_identity_id")
        with self._lock:
            row = self._connection.execute(
                "SELECT digest FROM contents WHERE content_identity_id = ?", (content_identity_id,)
            ).fetchone()
            if row is None:
                raise ContentNotFoundError(content_identity_id)
            return self.content_store.read(row[0])

    def put_snapshot(self, snapshot: Record) -> dict[str, Any]:
        value = _record(snapshot, "snapshot_identity_id")
        acquisition_id = value.get("acquisition_event_id")
        content_id = value.get("content_identity_id")
        if not isinstance(acquisition_id, str) or not isinstance(content_id, str):
            raise ValueError("snapshot must contain acquisition_event_id and content_identity_id")
        _uuid(acquisition_id, "acquisition_event_id")
        _uuid(content_id, "content_identity_id")
        if value.get("parent_snapshot_identity_id") is not None:
            _uuid(value["parent_snapshot_identity_id"], "parent_snapshot_identity_id")
        columns: dict[str, Any] = {
            "acquisition_event_id": acquisition_id,
            "content_identity_id": content_id,
            "parent_snapshot_identity_id": value.get("parent_snapshot_identity_id"),
        }
        return self._insert("snapshots", "snapshot_identity_id", value, columns)

    def get_snapshot(self, snapshot_identity_id: str) -> dict[str, Any] | None:
        _uuid(snapshot_identity_id, "snapshot_identity_id")
        return self._fetch("snapshots", "snapshot_identity_id", snapshot_identity_id)

    def list_snapshots(self) -> list[dict[str, Any]]:
        return self._list("snapshots", "snapshot_identity_id")

    def put_evidence_reference(self, evidence: Record) -> dict[str, Any]:
        value = _record(evidence, "evidence_reference_id")
        source_id = value.get("source_identity_id")
        acquisition_id = value.get("acquisition_event_id")
        snapshot_id = value.get("snapshot_identity_id")
        content_id = value.get("content_identity_id")
        if not all(isinstance(item, str) for item in (source_id, acquisition_id, snapshot_id, content_id)):
            raise ValueError("evidence reference must contain all lineage identifiers")
        _uuid(source_id, "source_identity_id")
        _uuid(acquisition_id, "acquisition_event_id")
        _uuid(snapshot_id, "snapshot_identity_id")
        _uuid(content_id, "content_identity_id")
        with self._lock:
            acquisition = self._fetch("acquisitions", "acquisition_event_id", acquisition_id)
            snapshot = self._fetch("snapshots", "snapshot_identity_id", snapshot_id)
            if acquisition is not None and acquisition.get("source_identity_id") != source_id:
                raise ReferenceIntegrityError("evidence source does not match acquisition source")
            if snapshot is not None and (
                snapshot.get("acquisition_event_id") != acquisition_id
                or snapshot.get("content_identity_id") != content_id
            ):
                raise ReferenceIntegrityError("evidence lineage does not match snapshot")
            return self._insert(
                "evidence_references", "evidence_reference_id", value,
                {
                    "source_identity_id": source_id,
                    "acquisition_event_id": acquisition_id,
                    "snapshot_identity_id": snapshot_id,
                    "content_identity_id": content_id,
                },
            )

    def get_evidence_reference(self, evidence_reference_id: str) -> dict[str, Any] | None:
        _uuid(evidence_reference_id, "evidence_reference_id")
        return self._fetch("evidence_references", "evidence_reference_id", evidence_reference_id)

    def list_evidence_references(self) -> list[dict[str, Any]]:
        return self._list("evidence_references", "evidence_reference_id")

    def put_task(self, task: Record) -> dict[str, Any]:
        value = _record(task, "task_id")
        request_id = value.get("request_id")
        definition_id = value.get("task_definition_id")
        if not isinstance(request_id, str) or not isinstance(definition_id, str):
            raise ValueError("task must contain request_id and task_definition_id")
        _uuid(request_id, "request_id")
        _uuid(definition_id, "task_definition_id")
        if not isinstance(value.get("attempt_ids"), list):
            raise ValueError("task must contain attempt_ids")
        _uuid_list(value["attempt_ids"], "attempt_ids")
        if "subject_refs" in value:
            _uuid_list(value["subject_refs"], "subject_refs")
        if "dependency_task_ids" in value:
            _uuid_list(value["dependency_task_ids"], "dependency_task_ids")
        prerequisites = value.get("prerequisites")
        if not isinstance(prerequisites, list):
            raise ValueError("prerequisites must be a list")
        required_prerequisite_fields = {
            "predicate": ("predicate", "operator", "expected"),
            "task": ("task_definition_id",),
            "resource": ("resource_type",),
            "capability": ("capability",),
        }
        for index, prerequisite in enumerate(prerequisites):
            if not isinstance(prerequisite, Mapping):
                raise ValueError(f"prerequisites[{index}] must be a mapping")
            kind = prerequisite.get("kind")
            if not isinstance(kind, str) or kind not in required_prerequisite_fields:
                raise ValueError(f"prerequisites[{index}] has an unsupported kind")
            missing = [field for field in required_prerequisite_fields[kind] if field not in prerequisite]
            if missing:
                raise ValueError(f"prerequisites[{index}] is missing {missing[0]}")
            if kind == "task":
                _uuid(prerequisite["task_definition_id"], f"prerequisites[{index}].task_definition_id")
            elif kind == "resource" and "resource_id" in prerequisite:
                _uuid(prerequisite["resource_id"], f"prerequisites[{index}].resource_id")
        target = value.get("target")
        if isinstance(target, Mapping) and "identity_id" in target:
            _uuid(target["identity_id"], "target.identity_id")
        return self._insert(
            "tasks", "task_id", value,
            {"request_id": request_id, "task_definition_id": definition_id},
        )

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        _uuid(task_id, "task_id")
        return self._fetch("tasks", "task_id", task_id)

    def list_tasks(self) -> list[dict[str, Any]]:
        return self._list("tasks", "task_id")

    def put_attempt(self, attempt: Record) -> dict[str, Any]:
        value = _record(attempt, "attempt_id")
        task_id = value.get("task_id")
        ordinal = value.get("ordinal")
        if not isinstance(task_id, str) or not isinstance(ordinal, int) or ordinal < 1:
            raise ValueError("attempt must contain task_id and positive ordinal")
        _uuid(task_id, "task_id")
        if value.get("provider_result_id") is not None:
            _uuid(value["provider_result_id"], "provider_result_id")
        if value.get("error_ids") is not None:
            _uuid_list(value["error_ids"], "error_ids")
        if value.get("warning_ids") is not None:
            _uuid_list(value["warning_ids"], "warning_ids")
        superseded_by = value.get("superseded_by_attempt_id")
        if superseded_by is not None:
            _uuid(superseded_by, "superseded_by_attempt_id")
            superseded = self._fetch("attempts", "attempt_id", superseded_by)
            if superseded is None:
                raise ReferenceIntegrityError("superseded attempt does not exist")
            if superseded.get("task_id") != task_id:
                raise ReferenceIntegrityError("superseded attempt belongs to a different task")
        stored = self._insert(
            "attempts", "attempt_id", value,
            {
                "task_id": task_id,
                "ordinal": ordinal,
                "superseded_by_attempt_id": value.get("superseded_by_attempt_id"),
            },
        )
        with self._lock:
            task = self._fetch("tasks", "task_id", task_id)
            if task is not None and value["attempt_id"] not in task["attempt_ids"]:
                task["attempt_ids"].append(value["attempt_id"])
                self._connection.execute(
                    "UPDATE tasks SET record_json = ? WHERE task_id = ?",
                    (canonical_json(task), task_id),
                )
                self._connection.commit()
        return stored

    def get_attempt(self, attempt_id: str) -> dict[str, Any] | None:
        _uuid(attempt_id, "attempt_id")
        return self._fetch("attempts", "attempt_id", attempt_id)

    def list_attempts(self, task_id: str | None = None) -> list[dict[str, Any]]:
        if task_id is not None:
            _uuid(task_id, "task_id")
        with self._lock:
            if task_id is None:
                rows = self._connection.execute(
                    "SELECT record_json FROM attempts ORDER BY task_id, ordinal"
                ).fetchall()
            else:
                rows = self._connection.execute(
                    "SELECT record_json FROM attempts WHERE task_id = ? ORDER BY ordinal", (task_id,)
                ).fetchall()
            return [json.loads(row[0]) for row in rows]


class EvidenceStore(SQLiteMetadataStore):
    """Combined SQLite metadata and content-addressed storage facade."""

    def __init__(self, database_path: str | Path, content_root: str | Path | None = None):
        super().__init__(database_path, content_root)
