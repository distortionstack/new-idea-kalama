"""In-memory identity registration for the standalone Evidence Collector."""

from .registry import (
    CANDIDATE_TYPES,
    IMAGE_IDENTITY_FIELDS,
    RESOURCE_TYPES,
    SUBJECT_KINDS,
    IdentityConflictError,
    IdentityError,
    IdentityRegistry,
    InvalidIdentityError,
    UnknownIdentityError,
    deterministic_identity_key,
    image_identity_fields,
)

__all__ = [
    "CANDIDATE_TYPES",
    "IMAGE_IDENTITY_FIELDS",
    "RESOURCE_TYPES",
    "SUBJECT_KINDS",
    "IdentityConflictError",
    "IdentityError",
    "IdentityRegistry",
    "InvalidIdentityError",
    "UnknownIdentityError",
    "deterministic_identity_key",
    "image_identity_fields",
]
