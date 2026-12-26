"""Reviewed, taxonomy-independent projection of collector facts and observations.

Policy selects exact record IDs, records reviewer confirmation and forbidden
label fragments. Review must cover every transmitted value and method binding.
Source locators and unselected fields are never transmitted; provenance IDs
resolve against the immutable bundle. Semantic leakage cannot be automated.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from standalone_evidence_collector.serialization import canonical_bytes
from standalone_evidence_collector.validation import validate_bundle

MAX_BYTES = 10 * 1024 * 1024
_SCHEMA = json.loads((Path(__file__).parent / "contracts/v1/classification-evidence-projection.schema.json").read_text(encoding="utf-8"))
_VALIDATOR = Draft202012Validator(_SCHEMA)


class ProjectionError(ValueError):
    """Invalid projection input or reference."""


class ReviewRequired(ProjectionError):
    """The selected evidence requires human review before transmission."""


def _canonical(value: Any) -> bytes:
    try:
        data = canonical_bytes(value)
    except (TypeError, ValueError, UnicodeError, RecursionError, OverflowError) as exc:
        raise ProjectionError("value is not canonical JSON") from exc
    if len(data) > MAX_BYTES:
        raise ProjectionError("projection input exceeds 10 MiB")
    return data


def _hash(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def validate_projection(projection: Any) -> None:
    _canonical(projection)
    errors = sorted(_VALIDATOR.iter_errors(projection), key=lambda e: (str(list(e.path)), e.message))
    if errors:
        raise ProjectionError(f"invalid projection: {errors[0].message}")
    records = projection["records"]
    evidence = projection["evidence"]
    methods = projection["methods"]
    for items, key in ((records, "record_id"), (evidence, "ref"), (methods, "method_id")):
        ids = [item[key] for item in items]
        if len(ids) != len(set(ids)):
            raise ProjectionError(f"duplicate {key}")
    records_by_id = {r["record_id"]: r for r in records}
    refs = {item["ref"] for item in evidence}
    used = {ref for record in records for ref in record["evidence_refs"]}
    if refs != used:
        raise ProjectionError("evidence must match record references")
    for method in methods:
        if not set(method["record_ids"]) <= records_by_id.keys():
            raise ProjectionError("method references unknown record")
        if not any(records_by_id[rid]["state"] == "OBSERVED" for rid in method["record_ids"]):
            raise ProjectionError("method requires observed evidence")
        method_refs = {ref for rid in method["record_ids"] for ref in records_by_id[rid]["evidence_refs"]}
        if set(method["evidence_refs"]) != method_refs:
            raise ProjectionError("method evidence must match its records")


def build_projection(bundle: dict, case_id: str, dataset_version: str, methods: list, policy: dict) -> dict:
    """Select reviewed records; methods bind stable IDs to selected evidence.

    Policy keys: policy_id, record_ids, forbidden_terms, review_status.
    Methods contain method_id, evidence_state, record_ids and evidence_refs.
    A reviewer, not this function, verifies method status and absence of labels.
    """
    _canonical(bundle)
    result = validate_bundle(bundle)
    if not result.valid:
        raise ProjectionError("invalid EvidenceBundle")
    if not isinstance(policy, dict) or set(policy) != {"policy_id", "record_ids", "forbidden_terms", "review_status"}:
        raise ProjectionError("invalid selection policy")
    if policy["review_status"] != "REVIEWED":
        raise ReviewRequired("selection requires review")
    selected = policy["record_ids"]
    terms = policy["forbidden_terms"]
    if not isinstance(selected, list) or not selected or len(selected) > 10000 or any(not isinstance(x, str) or not x for x in selected) or len(selected) != len(set(selected)):
        raise ProjectionError("invalid policy record IDs")
    if not isinstance(terms, list) or any(not isinstance(t, str) or not t.strip() for t in terms):
        raise ProjectionError("invalid forbidden terms")
    all_records = {}
    for kind, items in (("fact", bundle["fact_registry"]["facts"]), ("observation", bundle["observations"])):
        for item in items:
            ident = item["fact_id" if kind == "fact" else "observation_id"]
            if ident in all_records:
                raise ProjectionError("duplicate record ID in bundle")
            all_records[ident] = (kind, item)
    if not set(selected) <= all_records.keys():
        raise ProjectionError("policy references unknown record")
    records = []
    for ident in sorted(selected):
        kind, item = all_records[ident]
        subject = item.get("subject", {}).get("identity_id") if kind == "fact" else item.get("subject_ref")
        refs = item["evidence_reference_ids" if kind == "fact" else "evidence_references"]
        records.append({"record_id": ident, "kind": kind, "predicate": item["predicate"], "subject_ref": subject,
                        "value": deepcopy(item["value"]), "state": item["status"], "evidence_refs": sorted(refs),
                        "origin_attempt_id": item["origin_attempt_id"], "verification": deepcopy(item.get("verification"))})
    # Do not silently hide a conflicting or unknown sibling for a selected subject/predicate.
    groups = {(r["subject_ref"], r["predicate"]) for r in records}
    grouped = {}
    for ident, (kind, item) in all_records.items():
        subject = item.get("subject", {}).get("identity_id") if kind == "fact" else item.get("subject_ref")
        group = (subject, item["predicate"])
        grouped.setdefault(group, []).append((ident, item))
        if group in groups and item["status"] in {"CONFLICTING", "UNKNOWN"} and ident not in selected:
            raise ReviewRequired("selection omits conflicting or unknown evidence")
    for group in groups:
        siblings = grouped[group]
        if len({_canonical(item["value"]) for _, item in siblings}) > 1 and any(ident not in selected for ident, _ in siblings):
            raise ReviewRequired("selection omits differing evidence")
    by_ref = {e["evidence_reference_id"]: e for e in bundle["evidence_references"]}
    refs = sorted({ref for record in records for ref in record["evidence_refs"]})
    if not set(refs) <= by_ref.keys():
        raise ProjectionError("record references unknown evidence")
    evidence = [{"ref": ref, **{key: by_ref[ref][key] for key in ("source_identity_id", "acquisition_event_id", "snapshot_identity_id", "content_identity_id")}} for ref in refs]
    projection = {"contract_version": "1", "case_id": case_id, "dataset_version": dataset_version,
                  "bundle_sha256": _hash(bundle), "policy_id": policy["policy_id"], "policy_sha256": _hash(policy),
                  "methods": deepcopy(methods), "records": records, "evidence": evidence}
    validate_projection(projection)
    folded_terms = [term.casefold() for term in terms]
    if any(term in value.casefold() for value in _strings(projection) for term in folded_terms):
        raise ReviewRequired("selected evidence contains a forbidden label fragment")
    return projection


def projection_bytes(projection: dict) -> bytes:
    validate_projection(projection)
    return _canonical(projection)


def projection_hash(projection: dict) -> str:
    return hashlib.sha256(projection_bytes(projection)).hexdigest()
