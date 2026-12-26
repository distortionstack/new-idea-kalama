"""Dependency-free storage primitives for the standalone Evidence Collector."""

from .content import (
    ContentAddressedStore,
    ContentNotFoundError,
    ContentStoreError,
    DigestMismatchError,
    StoredContent,
    normalize_sha256,
)
from .sqlite import (
    EvidenceStore,
    MetadataStoreError,
    RecordConflictError,
    ReferenceIntegrityError,
    SQLiteMetadataStore,
)

__all__ = [
    "ContentAddressedStore",
    "ContentNotFoundError",
    "ContentStoreError",
    "DigestMismatchError",
    "EvidenceStore",
    "MetadataStoreError",
    "RecordConflictError",
    "ReferenceIntegrityError",
    "SQLiteMetadataStore",
    "StoredContent",
    "normalize_sha256",
]
