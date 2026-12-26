"""Immutable SHA-256 content-addressed file storage."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import tempfile
from typing import Mapping


class ContentStoreError(Exception):
    """Base error for content storage failures."""


class DigestMismatchError(ContentStoreError, ValueError):
    """The supplied digest does not identify the supplied or stored bytes."""


class ContentNotFoundError(ContentStoreError, FileNotFoundError):
    """The requested content file does not exist."""


@dataclass(frozen=True)
class StoredContent:
    """The immutable location and identity of a stored byte sequence."""

    digest: str
    byte_length: int
    path: Path


def normalize_sha256(digest: str | Mapping[str, object]) -> str:
    """Return the raw lowercase SHA-256 value from a contract or typed digest."""

    if isinstance(digest, Mapping):
        if digest.get("algorithm") != "sha256" or digest.get("encoding") != "hex":
            raise ValueError("digest must be a lowercase sha256 hex digest")
        value = digest.get("value")
    elif isinstance(digest, str):
        value = digest
        if value.startswith("content:sha256:"):
            value = value[len("content:sha256:"):]
        elif value.startswith("sha256:"):
            value = value[len("sha256:"):]
    else:
        value = None
    if not isinstance(value, str) or len(value) != 64 or value.lower() != value:
        raise ValueError("digest must be a lowercase sha256 hex digest")
    try:
        int(value, 16)
    except ValueError as exc:
        raise ValueError("digest must be a lowercase sha256 hex digest") from exc
    return value


class ContentAddressedStore:
    """Publish and read immutable files named by their SHA-256 digest."""

    def __init__(self, root: str | os.PathLike[str]):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def path_for(self, digest: str | Mapping[str, object]) -> Path:
        value = normalize_sha256(digest)
        return self.root / value[:2] / value[2:4] / value

    def _hash_file(self, path: Path) -> tuple[str, int]:
        digest = hashlib.sha256()
        length = 0
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
                length += len(chunk)
        return digest.hexdigest(), length

    def verify(self, digest: str | Mapping[str, object]) -> StoredContent:
        value = normalize_sha256(digest)
        path = self.path_for(value)
        if not path.is_file():
            raise ContentNotFoundError(str(path))
        actual, length = self._hash_file(path)
        if actual != value:
            raise DigestMismatchError(f"stored content digest mismatch: expected {value}, got {actual}")
        return StoredContent(value, length, path)

    def put(self, data: bytes, digest: str | Mapping[str, object]) -> StoredContent:
        """Atomically publish *data*, refusing mismatched or changed content."""

        if not isinstance(data, bytes):
            raise TypeError("content must be bytes")
        value = normalize_sha256(digest)
        actual = hashlib.sha256(data).hexdigest()
        if actual != value:
            raise DigestMismatchError(f"content digest mismatch: expected {value}, got {actual}")

        destination = self.path_for(value)
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists():
            existing = self.verify(value)
            if existing.byte_length != len(data):
                raise DigestMismatchError(f"stored content length mismatch for {value}")
            return existing

        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb", dir=destination.parent, prefix=".content-", delete=False
            ) as stream:
                temporary = Path(stream.name)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            # os.replace is atomic on one filesystem.  The destination is never
            # modified by the store after its first successful publication.
            os.replace(temporary, destination)
            temporary = None
            return self.verify(value)
        finally:
            if temporary is not None:
                try:
                    temporary.unlink()
                except FileNotFoundError:
                    pass

    def read(self, digest: str | Mapping[str, object]) -> bytes:
        stored = self.verify(digest)
        return stored.path.read_bytes()
