"""Experimental taxonomy v1; no production strategy or executable rules.

Files are limited to 10 MiB and paths to 64 categories from root to leaf.
Canonical bytes are compact sorted-key UTF-8 JSON without Unicode normalization;
array order is significant. Version 1 admits no JSON numbers.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, MutableMapping

from jsonschema import Draft202012Validator

MAX_BYTES = 10 * 1024 * 1024
MAX_DEPTH = 64
_SCHEMA = json.loads((Path(__file__).parent / "contracts/v1/research-taxonomy.schema.json").read_text(encoding="utf-8"))
_VALIDATOR = Draft202012Validator(_SCHEMA)


class TaxonomyError(ValueError):
    """Invalid taxonomy or conflicting taxonomy identity."""


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise TaxonomyError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_number(value: str) -> None:
    raise TaxonomyError("JSON numbers are not permitted in taxonomy v1")


def validate_taxonomy(taxonomy: Any) -> None:
    """Validate structure, example IDs, parent references, cycles and depth."""
    try:
        raw = json.dumps(taxonomy, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
        raise TaxonomyError("taxonomy is not valid UTF-8 JSON") from exc
    if len(raw) > MAX_BYTES:
        raise TaxonomyError("taxonomy exceeds 10 MiB")
    errors = sorted(_VALIDATOR.iter_errors(taxonomy), key=lambda e: (str(list(e.absolute_path)), e.message))
    if errors:
        error = errors[0]
        raise TaxonomyError(f"invalid taxonomy at {list(error.absolute_path)}: {error.message}")
    parents = {}
    for category in taxonomy["categories"]:
        ident = category["id"]
        if ident in parents:
            raise TaxonomyError(f"duplicate category id: {ident}")
        parents[ident] = category["parent_id"]
        for field in ("examples", "counterexamples"):
            ids = [example["id"] for example in category[field]]
            if len(ids) != len(set(ids)):
                raise TaxonomyError(f"duplicate {field} id in category {ident}")
    for ident in parents:
        visited = set()
        current = ident
        while current is not None:
            if current not in parents:
                raise TaxonomyError(f"missing parent: {current}")
            if current in visited:
                raise TaxonomyError(f"hierarchy cycle at: {current}")
            visited.add(current)
            if len(visited) > MAX_DEPTH:
                raise TaxonomyError("hierarchy exceeds depth 64")
            current = parents[current]


def load_taxonomy(path: str | Path) -> dict[str, Any]:
    """Read an external JSON taxonomy with duplicate-key detection."""
    try:
        with Path(path).open("rb") as source:
            raw = source.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise TaxonomyError("taxonomy exceeds 10 MiB")
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_int=_reject_number, parse_float=_reject_number,
                          parse_constant=_reject_number)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise TaxonomyError(f"cannot load taxonomy: {exc}") from exc
    validate_taxonomy(data)
    return data


def canonical_bytes(taxonomy: dict[str, Any]) -> bytes:
    """Serialize validated taxonomy, preserving Unicode and array order."""
    validate_taxonomy(taxonomy)
    return json.dumps(taxonomy, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def content_hash(taxonomy: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(taxonomy)).hexdigest()


def register_taxonomy(taxonomy: dict[str, Any], registry: MutableMapping[tuple[str, str], str]) -> str:
    """Register in caller-owned storage; reject different content for same identity."""
    digest = content_hash(taxonomy)
    key = (taxonomy["taxonomy_id"], taxonomy["version"])
    if key in registry and registry[key] != digest:
        raise TaxonomyError(f"conflicting taxonomy identity/version: {key}")
    registry[key] = digest
    return digest


def ancestors(taxonomy: dict[str, Any], category_id: str) -> list[str]:
    """Return parents nearest first; reject unknown category IDs."""
    validate_taxonomy(taxonomy)
    parents = {c["id"]: c["parent_id"] for c in taxonomy["categories"]}
    if category_id not in parents:
        raise TaxonomyError(f"unknown category: {category_id}")
    result = []
    current = parents[category_id]
    while current is not None:
        result.append(current)
        current = parents[current]
    return result


def children(taxonomy: dict[str, Any], category_id: str | None = None) -> list[str]:
    """Return immediate children in configuration order; None returns roots."""
    validate_taxonomy(taxonomy)
    if category_id is not None and category_id not in {c["id"] for c in taxonomy["categories"]}:
        raise TaxonomyError(f"unknown category: {category_id}")
    return [c["id"] for c in taxonomy["categories"] if c["parent_id"] == category_id]
