"""Canonical JSON and content-addressed bundle serialization.

The collector emits JSON-compatible contract objects.  This module deliberately
does not load schemas or call application code: identical values always produce
identical bytes, regardless of mapping insertion order.
"""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from datetime import date, datetime, time
from enum import Enum
import hashlib
import json
import math
from typing import Any, Mapping
from uuid import UUID


class CanonicalSerializationError(TypeError):
    """Raised when a value cannot be represented deterministically as JSON."""


def canonicalize(value: Any) -> Any:
    """Return a JSON-compatible canonical value.

    Object keys are sorted during encoding; arrays keep their contract order.
    Sets are accepted as convenience input and are sorted by their canonical
    representation because set iteration order is not semantic.
    """

    if is_dataclass(value) and not isinstance(value, type):
        return canonicalize(asdict(value))
    if isinstance(value, Enum):
        return canonicalize(value.value)
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalSerializationError("non-finite numbers are not canonical JSON")
        return 0 if value == 0 else value
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalSerializationError("object keys must be strings")
            if key in result:
                raise CanonicalSerializationError(f"duplicate object key: {key}")
            result[key] = canonicalize(item)
        return result
    if isinstance(value, (list, tuple)):
        return [canonicalize(item) for item in value]
    if isinstance(value, (set, frozenset)):
        items = [canonicalize(item) for item in value]
        return sorted(items, key=lambda item: canonical_bytes(item))
    raise CanonicalSerializationError(f"unsupported value type: {type(value).__name__}")


def canonical_json(value: Any) -> str:
    """Serialize *value* as compact, UTF-8-safe canonical JSON text."""

    return json.dumps(
        canonicalize(value),
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    )


def canonical_bytes(value: Any) -> bytes:
    """Serialize *value* as canonical UTF-8 JSON bytes."""

    return canonical_json(value).encode("utf-8")


def _without_bundle_digest(bundle: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in bundle.items() if key != "bundle_digest"}


def bundle_digest(bundle: Mapping[str, Any]) -> str:
    """Return the typed SHA-256 digest of a bundle, excluding its digest field."""

    if not isinstance(bundle, Mapping):
        raise TypeError("bundle must be a mapping")
    digest = hashlib.sha256(canonical_bytes(_without_bundle_digest(bundle))).hexdigest()
    return f"bundle:sha256:{digest}"


def compute_bundle_digest(bundle: Mapping[str, Any]) -> str:
    """Return the raw SHA-256 hex digest used by the v1 Digest object."""

    return bundle_digest(bundle).split(":", 2)[-1]


def bundle_digest_object(bundle: Mapping[str, Any]) -> dict[str, str]:
    """Return the v1 typed digest object for a bundle."""

    return {"algorithm": "sha256", "encoding": "hex", "value": compute_bundle_digest(bundle)}


def with_bundle_digest(bundle: Mapping[str, Any]) -> dict[str, Any]:
    """Copy a bundle and attach the digest calculated without that field."""

    result = dict(_without_bundle_digest(bundle))
    if isinstance(bundle.get("bundle_digest"), Mapping) or "canonical_digest_spec" in bundle:
        result["bundle_digest"] = bundle_digest_object(result)
    else:
        result["bundle_digest"] = bundle_digest(result)
    return result


def serialize_bundle(bundle: Mapping[str, Any], *, include_digest: bool = True) -> bytes:
    """Serialize a bundle, optionally adding its deterministic bundle digest."""

    value: Mapping[str, Any] = with_bundle_digest(bundle) if include_digest else bundle
    return canonical_bytes(value)


# Explicit aliases keep the public names readable at call sites and avoid
# duplicating serialization logic.
canonical_json_bytes = canonical_bytes
canonical_serialize = canonical_bytes
