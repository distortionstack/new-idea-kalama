"""Validation and derivation of collector identity primitives."""

from __future__ import annotations

import hashlib
import re
from typing import Any, Mapping
from uuid import UUID

from standalone_evidence_collector.serialization.canonical import canonical_bytes


UUID_V4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
TYPED_SHA256_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,63}:sha256:[0-9a-f]{64}$")


def is_uuid_v4(value: Any) -> bool:
    if not isinstance(value, str) or not UUID_V4_RE.fullmatch(value):
        return False
    try:
        return UUID(value).version == 4 and str(UUID(value)) == value
    except ValueError:
        return False


def validate_uuid_v4(value: Any, *, field: str = "id") -> None:
    if not is_uuid_v4(value):
        raise ValueError(f"{field} must be a canonical lowercase UUID_V4")


def is_typed_hash(value: Any, *, namespace: str | None = None) -> bool:
    if isinstance(value, str):
        return bool(TYPED_SHA256_RE.fullmatch(value)) and (namespace is None or value.split(":", 1)[0] == namespace)
    if not isinstance(value, Mapping):
        return False
    key_type = value.get("key_type")
    if namespace is not None and key_type != namespace:
        return False
    if not isinstance(key_type, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{1,63}", key_type):
        return False
    if not isinstance(value.get("canonical_form"), str) or not value["canonical_form"]:
        return False
    digest = value.get("digest")
    if not isinstance(digest, Mapping) or digest.get("algorithm") != "sha256" or digest.get("encoding") != "hex":
        return False
    return isinstance(digest.get("value"), str) and bool(re.fullmatch(r"[0-9a-f]{64}", digest["value"]))


def validate_typed_hash(value: Any, *, namespace: str | None = None, field: str = "hash") -> None:
    if not is_typed_hash(value, namespace=namespace):
        expected = f"{namespace}:sha256:<64 lowercase hex characters>" if namespace else \
            "<namespace>:sha256:<64 lowercase hex characters>"
        raise ValueError(f"{field} must match {expected}")


def deterministic_hash_key(value: Any, *, key_type: str) -> dict[str, Any]:
    """Build the v1 object form of a deterministic typed hash key."""

    encoded = canonical_bytes(value)
    canonical_form = encoded.decode("utf-8")
    return {
        "key_type": key_type,
        "canonical_form": canonical_form,
        "digest": {"algorithm": "sha256", "encoding": "hex", "value": hashlib.sha256(encoded).hexdigest()},
    }


def deterministic_typed_hash(value: Any, *, namespace: str) -> str:
    """Hash canonical identity data with an explicit type namespace."""

    if not re.fullmatch(r"[a-z][a-z0-9_.-]{1,63}", namespace):
        raise ValueError("invalid typed-hash namespace")
    return f"{namespace}:sha256:{hashlib.sha256(canonical_bytes(value)).hexdigest()}"


def expected_deduplication_key(identity: Mapping[str, Any], *, namespace: str) -> str:
    return deterministic_typed_hash(identity, namespace=namespace)
