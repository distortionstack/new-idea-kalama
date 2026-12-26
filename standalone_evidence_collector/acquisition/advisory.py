"""Bounded, read-only acquisition for advisory JSON documents.

This module is deliberately separate from the ``advisory-lookup`` provider.
The provider validates and publishes caller-shaped records; this adapter is
responsible for obtaining those records from explicitly configured local files
or allowlisted HTTP JSON endpoints.  No applicability decision is made here:
affected, fixed, and applicability claims remain source claims with
applicability ``UNKNOWN`` unless a later, evidence-backed task verifies them.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler
from uuid import UUID

from standalone_evidence_collector.serialization.canonical import canonical_bytes, canonical_json
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key, validate_uuid_v4


ADVISORY_ACQUISITION_VERSION = "0.1.0"
DEFAULT_MAX_BYTES = 2_000_000
DEFAULT_MAX_RECORDS = 128
DEFAULT_TIMEOUT_SECONDS = 5

_JSON_KEYS = ("records", "advisories", "items", "results", "vulnerabilities", "vulns")
_ID_KEYS = ("vulnerability_id", "vulnerabilityId", "VulnerabilityID", "id", "cve", "CVE")
_ALLOWED_SCHEMES = frozenset({"http", "https"})


class AdvisoryAcquisitionError(ValueError):
    """Invalid acquisition configuration or source record."""


@dataclass(frozen=True, slots=True)
class AdvisoryAcquisitionPolicy:
    """Explicit ceilings and allowlists for advisory acquisition."""

    allowed_local_roots: tuple[str, ...] = ()
    allowed_http_hosts: tuple[str, ...] = ()
    max_bytes: int = DEFAULT_MAX_BYTES
    max_records: int = DEFAULT_MAX_RECORDS
    max_network_requests: int = 0
    max_download_bytes: int = DEFAULT_MAX_BYTES
    max_snapshot_bytes: int = DEFAULT_MAX_BYTES
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        roots = tuple(os.fspath(item) for item in self.allowed_local_roots)
        hosts = tuple(str(item).lower().rstrip(".") for item in self.allowed_http_hosts)
        if len(roots) != len(set(roots)):
            raise AdvisoryAcquisitionError("allowed_local_roots must not contain duplicates")
        if len(hosts) != len(set(hosts)):
            raise AdvisoryAcquisitionError("allowed_http_hosts must not contain duplicates")
        if any(not item or "/" in item or ":" in item for item in hosts):
            raise AdvisoryAcquisitionError("allowed_http_hosts must contain host names, not URLs")
        object.__setattr__(self, "allowed_local_roots", roots)
        object.__setattr__(self, "allowed_http_hosts", hosts)
        for name in (
            "max_bytes",
            "max_records",
            "max_network_requests",
            "max_download_bytes",
            "max_snapshot_bytes",
            "timeout_seconds",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise AdvisoryAcquisitionError(f"{name} must be a non-negative integer")
        if self.timeout_seconds < 1:
            raise AdvisoryAcquisitionError("timeout_seconds must be positive")
        if self.max_bytes < 1 or self.max_records < 1:
            raise AdvisoryAcquisitionError("max_bytes and max_records must be positive")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | None) -> "AdvisoryAcquisitionPolicy":
        if value is None:
            return cls()
        if not isinstance(value, Mapping):
            raise AdvisoryAcquisitionError("policy must be a mapping")
        aliases = {
            "local_roots": "allowed_local_roots",
            "http_allowlist": "allowed_http_hosts",
            "max_snapshot_bytes": "max_snapshot_bytes",
        }
        fields = {}
        allowed = set(cls.__dataclass_fields__) | set(aliases)
        unknown = set(value) - allowed
        if unknown:
            raise AdvisoryAcquisitionError(f"policy contains unsupported fields: {sorted(unknown)}")
        for key, item in value.items():
            fields[aliases.get(key, key)] = item
        return cls(**fields)


@dataclass(frozen=True, slots=True)
class AdvisoryAcquisitionResult:
    """JSON-compatible acquisition result and provider hand-off."""

    status: str
    advisories: tuple[Mapping[str, Any], ...] = ()
    sources: tuple[Mapping[str, Any], ...] = ()
    warnings: tuple[Mapping[str, Any], ...] = ()
    errors: tuple[Mapping[str, Any], ...] = ()
    gaps: tuple[Mapping[str, Any], ...] = ()
    requested_vulnerabilities: tuple[str, ...] = ()
    resource_usage: Mapping[str, int] = field(default_factory=dict)
    verification: Mapping[str, str] = field(default_factory=dict)

    @property
    def records(self) -> tuple[Mapping[str, Any], ...]:
        """Alias used by acquisition planners and provider adapters."""

        return self.advisories

    def to_provider_inputs(self) -> dict[str, Any]:
        """Return inputs accepted by ``advisory-lookup``."""

        return {
            "advisories": [dict(item) for item in self.advisories],
            "vulnerability_references": list(self.requested_vulnerabilities),
            "resource_usage": dict(self.resource_usage),
            "raw_snapshot_ids": sorted(
                {
                    item["provenance"]["snapshot_identity_id"]
                    for item in self.advisories
                    if isinstance(item.get("provenance"), Mapping)
                }
            ),
        }

    def to_record(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "advisories": [dict(item) for item in self.advisories],
            "records": [dict(item) for item in self.advisories],
            "sources": [dict(item) for item in self.sources],
            "warnings": [dict(item) for item in self.warnings],
            "errors": [dict(item) for item in self.errors],
            "gaps": [dict(item) for item in self.gaps],
            "requested_vulnerabilities": list(self.requested_vulnerabilities),
            "resource_usage": dict(self.resource_usage),
            "verification": dict(self.verification),
            "provider_inputs": self.to_provider_inputs(),
        }

    def __getitem__(self, key: str) -> Any:
        return self.to_record()[key]


def _uuid(seed_type: str, value: Any) -> str:
    digest = bytearray(hashlib.sha256(canonical_bytes({"seed_type": seed_type, "value": value})).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(digest)))


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _timestamp(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AdvisoryAcquisitionError(f"{field_name} must be a non-empty RFC 3339 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AdvisoryAcquisitionError(f"{field_name} must be an RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise AdvisoryAcquisitionError(f"{field_name} must include an explicit UTC offset")
    return value


def _text(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AdvisoryAcquisitionError(f"{field_name} must be a non-empty string")
    return value.strip()


def _as_sequence(value: Any, field_name: str) -> tuple[Any, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, (list, tuple)):
        raise AdvisoryAcquisitionError(f"{field_name} must be a bounded list or tuple")
    return tuple(value)


def _validate_ids(values: Sequence[str], field_name: str) -> tuple[str, ...]:
    if isinstance(values, (str, bytes, bytearray)):
        raise AdvisoryAcquisitionError(f"{field_name} must be a bounded list or tuple")
    result = tuple(values)
    if any(not isinstance(item, str) or not item for item in result):
        raise AdvisoryAcquisitionError(f"{field_name} must contain non-empty strings")
    if len(result) != len(set(result)):
        raise AdvisoryAcquisitionError(f"{field_name} must not contain duplicates")
    return result


def _safe_child(path: Path, roots: Sequence[str]) -> bool:
    if not roots:
        return False
    resolved = path.resolve(strict=False)
    for raw_root in roots:
        root = Path(raw_root).resolve(strict=False)
        try:
            resolved.relative_to(root)
        except ValueError:
            continue
        return True
    return False


def _error(
    code: str,
    message: str,
    locator: str,
    *,
    occurred_at: str,
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "error_id": _uuid("advisory.acquisition.error", {"code": code, "message": message, "locator": locator}),
        "code": code,
        "message": message,
        "severity": "error",
        "occurred_at": occurred_at,
        "retryable": code in {"SOURCE_UNAVAILABLE", "ACQUISITION_FAILED", "TIMEOUT"},
        "details": {"locator": locator, **dict(details or {})},
    }


def _warning(code: str, message: str, locator: str, *, occurred_at: str) -> dict[str, Any]:
    return {
        "warning_id": _uuid("advisory.acquisition.warning", {"code": code, "message": message, "locator": locator}),
        "code": code,
        "message": message,
        "occurred_at": occurred_at,
    }


def _source_lineage(
    locator: Mapping[str, Any],
    raw_bytes: bytes,
    *,
    authority: str,
    transport: str,
    request_id: str,
    captured_at: str,
    evidence_reference_id: str | None = None,
) -> dict[str, Any]:
    digest = hashlib.sha256(raw_bytes).hexdigest()
    source_material = {"authority": authority, "locator": locator, "transport": transport}
    source_id = _uuid("advisory.source", source_material)
    acquisition_id = _uuid("advisory.acquisition", {"source": source_id, "digest": digest})
    content_id = _uuid("advisory.content", {"digest": digest, "media_type": "application/json"})
    snapshot_id = _uuid("advisory.snapshot", {"acquisition": acquisition_id, "content": content_id})
    evidence_id = _uuid("advisory.evidence", {"snapshot": snapshot_id, "locator": locator})
    return {
        "source_identity": {
            "source_identity_id": source_id,
            "source_key": deterministic_hash_key(source_material, key_type="source"),
            "source_type": "registry" if transport == "http" else "local_file",
            "authority": authority,
            "locator": dict(locator),
            "trust": "unknown",
            "provider_name": "advisory-acquisition",
            "provider_version": ADVISORY_ACQUISITION_VERSION,
        },
        "acquisition_event": {
            "acquisition_event_id": acquisition_id,
            "request_id": request_id,
            "source_identity_id": source_id,
            "method": "download" if transport == "http" else "read",
            "transport": transport,
            "status": "succeeded",
        },
        "content_identity": {
            "content_identity_id": content_id,
            "content_key": deterministic_hash_key({"digest": digest, "media_type": "application/json"}, key_type="content"),
            "digest": {"algorithm": "sha256", "encoding": "hex", "value": digest},
            "byte_length": len(raw_bytes),
            "media_type": "application/json",
            "representation": "raw",
        },
        "snapshot_identity": {
            "snapshot_identity_id": snapshot_id,
            "snapshot_key": deterministic_hash_key({"acquisition_event_id": acquisition_id, "content_identity_id": content_id}, key_type="snapshot"),
            "acquisition_event_id": acquisition_id,
            "content_identity_id": content_id,
            "captured_at": captured_at,
            "snapshot_type": "raw",
        },
        "evidence_reference_id": evidence_reference_id or evidence_id,
        "content_sha256": digest,
    }


def _claim_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value.strip() or None
    if isinstance(value, (list, tuple, dict)):
        return canonical_json(value)
    return str(value)


def _first(mapping: Mapping[str, Any], keys: Iterable[str]) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return None


def _extract_id(record: Mapping[str, Any]) -> str | None:
    value = _first(record, _ID_KEYS)
    if isinstance(value, Mapping):
        value = _first(value, _ID_KEYS)
    return str(value).strip() if value is not None and str(value).strip() else None


def _nvd_record(record: Mapping[str, Any]) -> dict[str, Any]:
    cve = record.get("cve") if isinstance(record.get("cve"), Mapping) else record
    identifier = _extract_id(cve) or _extract_id(record)
    configurations = record.get("configurations", cve.get("configurations"))
    normalized: dict[str, Any] = {"vulnerability_id": identifier or "UNKNOWN"}
    if configurations is not None:
        normalized["affected_range"] = _claim_text(configurations)
    if "fixed_version" in record:
        normalized["fixed_version"] = _claim_text(record["fixed_version"])
    return normalized


def _osv_record(record: Mapping[str, Any]) -> dict[str, Any]:
    identifier = _extract_id(record) or "UNKNOWN"
    affected = record.get("affected")
    fixed: list[str] = []
    affected_claim: str | None = None
    if isinstance(affected, list):
        for item in affected:
            if not isinstance(item, Mapping):
                continue
            ranges = item.get("ranges")
            if affected_claim is None:
                affected_claim = _claim_text(ranges if ranges is not None else item.get("versions"))
            if isinstance(ranges, list):
                for range_item in ranges:
                    if not isinstance(range_item, Mapping):
                        continue
                    events = range_item.get("events")
                    if isinstance(events, list):
                        for change in events:
                            if isinstance(change, Mapping) and change.get("fixed"):
                                fixed.append(str(change["fixed"]))
    normalized: dict[str, Any] = {"vulnerability_id": identifier}
    if affected_claim:
        normalized["affected_range"] = affected_claim
    if not fixed and isinstance(record.get("fixed_version"), str):
        fixed.append(record["fixed_version"])
    if fixed:
        normalized["fixed_version"] = ",".join(sorted(set(fixed)))
    return normalized


def _trivy_record(record: Mapping[str, Any]) -> dict[str, Any]:
    normalized: dict[str, Any] = {"vulnerability_id": _extract_id(record) or "UNKNOWN"}
    fixed = _first(record, ("FixedVersion", "fixed_version", "fixedVersion"))
    if fixed is not None:
        normalized["fixed_version"] = _claim_text(fixed)
    status = _first(record, ("Status", "status"))
    if status is not None:
        normalized["scanner_finding"] = _claim_text(status)
    return normalized


def _normalize_record(record: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(record, Mapping):
        raise AdvisoryAcquisitionError("advisory record must be an object")
    if any(key in record for key in ("VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion")):
        normalized = _trivy_record(record)
    elif isinstance(record.get("cve"), Mapping) or "configurations" in record:
        normalized = _nvd_record(record)
    elif "affected" in record and ("id" in record or "schema" in record):
        normalized = _osv_record(record)
    else:
        identifier = _extract_id(record)
        if not identifier:
            raise AdvisoryAcquisitionError("advisory record has no vulnerability identifier")
        normalized = {"vulnerability_id": identifier}
        for target, aliases in {
            "affected_range": ("affected_range", "affectedRange", "range"),
            "fixed_version": ("fixed_version", "fixedVersion", "FixedVersion"),
            "scanner_finding": ("scanner_finding", "finding", "scannerFinding"),
        }.items():
            value = _first(record, aliases)
            if value is not None:
                normalized[target] = _claim_text(value)
        for flag in ("affected", "applicable"):
            if flag in record and isinstance(record[flag], bool):
                normalized[flag] = record[flag]
    if normalized.get("vulnerability_id") == "UNKNOWN":
        raise AdvisoryAcquisitionError("advisory record has no vulnerability identifier")
    return normalized


def _document_records(document: Any) -> tuple[Mapping[str, Any], ...]:
    if isinstance(document, list):
        return tuple(document)
    if not isinstance(document, Mapping):
        raise AdvisoryAcquisitionError("advisory JSON root must be an object or array")
    for key in _JSON_KEYS:
        if key in document:
            value = document[key]
            if not isinstance(value, list):
                raise AdvisoryAcquisitionError(f"advisory JSON field {key} must be a bounded list")
            return tuple(value)
    if _extract_id(document):
        return (document,)
    raise AdvisoryAcquisitionError("advisory JSON contains no supported record collection")


def _read_local(path_value: Any, policy: AdvisoryAcquisitionPolicy) -> tuple[str, bytes, Mapping[str, Any]]:
    path = Path(os.fspath(path_value)).resolve(strict=False)
    locator = str(path)
    if not _safe_child(path, policy.allowed_local_roots):
        raise PermissionError("local advisory file is outside the configured allowlist")
    if not path.is_file():
        raise FileNotFoundError(locator)
    size = path.stat().st_size
    if size > policy.max_bytes:
        raise OverflowError(f"local advisory file exceeds max_bytes ({size} > {policy.max_bytes})")
    data = path.read_bytes()
    if len(data) > policy.max_bytes:
        raise OverflowError("local advisory file exceeded max_bytes while reading")
    return locator, data, {"kind": "file_path", "value": locator}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req: Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _validate_http_endpoint(url: str, policy: AdvisoryAcquisitionPolicy) -> None:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme not in _ALLOWED_SCHEMES or not host or host not in policy.allowed_http_hosts:
        raise PermissionError("HTTP advisory endpoint is not allowlisted")
    if parsed.username or parsed.password:
        raise PermissionError("HTTP advisory endpoint must not contain credentials")


def _read_http(
    url: str,
    policy: AdvisoryAcquisitionPolicy,
    *,
    max_read_bytes: int | None = None,
) -> tuple[str, bytes, Mapping[str, Any]]:
    _validate_http_endpoint(url, policy)
    read_limit = min(policy.max_bytes, max_read_bytes if max_read_bytes is not None else policy.max_bytes)
    if read_limit < 1:
        raise OverflowError("max_download_bytes exceeded")
    request = Request(url, headers={"Accept": "application/json"}, method="GET")
    opener = build_opener(_NoRedirect)
    with opener.open(request, timeout=policy.timeout_seconds) as response:
        content_type = response.headers.get("Content-Type", "")
        if content_type and "json" not in content_type.lower():
            raise AdvisoryAcquisitionError("HTTP advisory endpoint did not return JSON")
        declared = response.headers.get("Content-Length")
        if declared and declared.isdigit() and int(declared) > read_limit:
            raise OverflowError("HTTP advisory response exceeds max_bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = response.read(min(64 * 1024, read_limit - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > read_limit:
                raise OverflowError("HTTP advisory response exceeds max_bytes")
            chunks.append(chunk)
    return url, b"".join(chunks), {"kind": "uri", "value": url}


def _record_with_provenance(
    normalized: Mapping[str, Any],
    lineage: Mapping[str, Any],
    *,
    observed_at: str,
) -> dict[str, Any]:
    record = dict(normalized)
    record["provenance"] = {
        "source_identity_id": lineage["source_identity"]["source_identity_id"],
        "acquisition_event_id": lineage["acquisition_event"]["acquisition_event_id"],
        "snapshot_identity_id": lineage["snapshot_identity"]["snapshot_identity_id"],
        "content_identity_id": lineage["content_identity"]["content_identity_id"],
        "locator": dict(lineage["source_identity"]["locator"], fragment="/records"),
    }
    record["evidence_reference_ids"] = [lineage["evidence_reference_id"]]
    record["observed_at"] = observed_at
    return record


def acquire_advisories(
    *,
    vulnerability_references: Sequence[str] = (),
    local_files: Sequence[str | os.PathLike[str]] = (),
    http_endpoints: Sequence[str] = (),
    policy: AdvisoryAcquisitionPolicy | Mapping[str, Any] | None = None,
    observed_at: str | None = None,
    request_id: str | None = None,
    evidence_reference_ids: Sequence[str] = (),
) -> AdvisoryAcquisitionResult:
    """Acquire advisory records from explicitly configured sources.

    ``local_files`` and ``http_endpoints`` are both explicit source selections;
    a path is accepted only below ``allowed_local_roots`` and a URL is accepted
    only when its exact hostname is in ``allowed_http_hosts``.  The returned
    ``advisories`` can be passed directly to ``advisory-lookup`` using
    :meth:`AdvisoryAcquisitionResult.to_provider_inputs`.
    """

    limits = policy if isinstance(policy, AdvisoryAcquisitionPolicy) else AdvisoryAcquisitionPolicy.from_mapping(policy)
    references = _validate_ids(vulnerability_references, "vulnerability_references")
    local_sources = _as_sequence(local_files, "local_files")
    http_sources = _as_sequence(http_endpoints, "http_endpoints")
    timestamp = _timestamp(observed_at or _now(), "observed_at")
    if request_id is None:
        request_id = _uuid(
            "advisory.request",
            {"references": references, "local_files": tuple(map(str, local_sources)), "http_endpoints": tuple(map(str, http_sources))},
        )
    else:
        try:
            validate_uuid_v4(request_id, field="request_id")
        except ValueError as exc:
            raise AdvisoryAcquisitionError(str(exc)) from exc
    supplied_evidence_ids = tuple(evidence_reference_ids)
    for index, value in enumerate(supplied_evidence_ids):
        try:
            validate_uuid_v4(value, field=f"evidence_reference_ids[{index}]")
        except ValueError as exc:
            raise AdvisoryAcquisitionError(str(exc)) from exc
    if len(supplied_evidence_ids) not in {0, 1, len(local_sources) + len(http_sources)}:
        raise AdvisoryAcquisitionError("evidence_reference_ids must contain one ID or one ID per source")

    advisories: list[Mapping[str, Any]] = []
    sources: list[Mapping[str, Any]] = []
    warnings: list[Mapping[str, Any]] = []
    errors: list[Mapping[str, Any]] = []
    gaps: list[Mapping[str, Any]] = []
    usage = {"network_requests": 0, "download_bytes": 0, "snapshot_bytes": 0, "candidates": 0}
    truncation = False

    source_specs = [(item, "local") for item in local_sources] + [(item, "http") for item in http_sources]
    for source_index, (source_value, transport) in enumerate(source_specs):
        locator_text = os.fspath(source_value) if transport == "local" else str(source_value)
        try:
            if transport == "local":
                locator, raw_bytes, locator = _read_local(source_value, limits)
            else:
                _validate_http_endpoint(str(source_value), limits)
                if usage["network_requests"] >= limits.max_network_requests:
                    raise OverflowError("max_network_requests exceeded")
                usage["network_requests"] += 1
                locator, raw_bytes, locator = _read_http(
                    str(source_value),
                    limits,
                    max_read_bytes=limits.max_download_bytes - usage["download_bytes"],
                )
                usage["download_bytes"] += len(raw_bytes)
                if usage["download_bytes"] > limits.max_download_bytes:
                    raise OverflowError("max_download_bytes exceeded")
            usage["snapshot_bytes"] += len(raw_bytes)
            if usage["snapshot_bytes"] > limits.max_snapshot_bytes:
                raise OverflowError("max_snapshot_bytes exceeded")
            document = json.loads(raw_bytes.decode("utf-8"))
            raw_records = _document_records(document)
            lineage = _source_lineage(
                locator,
                raw_bytes,
                authority=(urlsplit(locator["value"]).hostname or "configured-local") if locator["kind"] == "uri" else "configured-local",
                transport=transport,
                request_id=request_id,
                captured_at=timestamp,
                evidence_reference_id=(
                    supplied_evidence_ids[0]
                    if len(supplied_evidence_ids) == 1
                    else supplied_evidence_ids[source_index]
                    if supplied_evidence_ids
                    else None
                ),
            )
            source_entry = {
                "source_locator": dict(locator),
                "source_identity": lineage["source_identity"],
                "acquisition_event": lineage["acquisition_event"],
                "snapshot_identity": lineage["snapshot_identity"],
                "content_identity": lineage["content_identity"],
                "evidence_reference_id": lineage["evidence_reference_id"],
                "content_sha256": lineage["content_sha256"],
                "raw": document,
                "raw_record_count": len(raw_records),
                "truncated": False,
                "evidence_reference": {
                    "evidence_reference_id": lineage["evidence_reference_id"],
                    "source_identity_id": lineage["source_identity"]["source_identity_id"],
                    "acquisition_event_id": lineage["acquisition_event"]["acquisition_event_id"],
                    "snapshot_identity_id": lineage["snapshot_identity"]["snapshot_identity_id"],
                    "content_identity_id": lineage["content_identity"]["content_identity_id"],
                    "locator": dict(locator),
                },
                "verification": {
                    "integrity": "PASSED",
                    "authenticity": "UNKNOWN",
                    "applicability": "UNKNOWN",
                    "status": "UNVERIFIED",
                },
            }
            sources.append(source_entry)
            remaining = limits.max_records - len(advisories)
            if len(raw_records) > remaining:
                raw_records = raw_records[: max(remaining, 0)]
                truncation = True
                source_entry["truncated"] = True
                warnings.append(
                    _warning(
                        "PARTIAL_RESULT",
                        "advisory records were truncated at the configured max_records limit",
                        locator_text,
                        occurred_at=timestamp,
                    )
                )
            for raw_record in raw_records:
                normalized = _normalize_record(raw_record)
                if references and normalized["vulnerability_id"] not in references:
                    continue
                advisories.append(_record_with_provenance(normalized, lineage, observed_at=timestamp))
        except PermissionError as exc:
            errors.append(_error("POLICY_BLOCKED", str(exc), locator_text, occurred_at=timestamp))
            gaps.append({"source": locator_text, "status": "BLOCKED", "reason": str(exc)})
        except OverflowError as exc:
            errors.append(_error("POLICY_BLOCKED", str(exc), locator_text, occurred_at=timestamp))
            gaps.append({"source": locator_text, "status": "BLOCKED", "reason": str(exc)})
        except FileNotFoundError as exc:
            errors.append(_error("SOURCE_UNAVAILABLE", "advisory source is unavailable", locator_text, occurred_at=timestamp, details={"error": str(exc)}))
            gaps.append({"source": locator_text, "status": "UNKNOWN", "reason": "SOURCE_UNAVAILABLE"})
        except (HTTPError, URLError, TimeoutError, OSError) as exc:
            errors.append(_error("SOURCE_UNAVAILABLE", "advisory source could not be read", locator_text, occurred_at=timestamp, details={"error": str(exc)}))
            gaps.append({"source": locator_text, "status": "UNKNOWN", "reason": "SOURCE_UNAVAILABLE"})
        except (UnicodeDecodeError, json.JSONDecodeError, AdvisoryAcquisitionError) as exc:
            errors.append(_error("PARSE_FAILED", "advisory source is not valid supported JSON", locator_text, occurred_at=timestamp, details={"error": str(exc)}))
            gaps.append({"source": locator_text, "status": "UNKNOWN", "reason": "PARSE_FAILED"})

    by_id: dict[str, set[str]] = {}
    for record in advisories:
        identifier = str(record["vulnerability_id"])
        claim = canonical_json({key: record.get(key) for key in ("affected_range", "fixed_version", "affected", "applicable")})
        by_id.setdefault(identifier, set()).add(claim)
    for identifier, claims in sorted(by_id.items()):
        if len(claims) > 1:
            warnings.append(
                _warning(
                    "CONFLICTING_EVIDENCE",
                    f"advisory sources provide conflicting claims for {identifier}; claims remain source-specific",
                    identifier,
                    occurred_at=timestamp,
                )
            )
    found = {str(item["vulnerability_id"]) for item in advisories}
    for identifier in sorted(set(references) - found):
        warnings.append(_warning("UNKNOWN_VALUE", f"no acquired advisory record for {identifier}; absence is not negative evidence", identifier, occurred_at=timestamp))
        gaps.append({"vulnerability_id": identifier, "status": "UNKNOWN", "reason": "ADVISORY_NOT_FOUND"})

    if advisories and (errors or warnings or truncation):
        status = "PARTIAL"
    elif advisories:
        status = "COLLECTED"
    elif errors and all(error["code"] == "POLICY_BLOCKED" for error in errors):
        status = "BLOCKED"
    else:
        status = "UNKNOWN"
    verification = {
        "source_integrity": "PASSED" if sources else "UNKNOWN",
        "source_authenticity": "UNKNOWN",
        "affected_claims": "OBSERVED" if any("affected_range" in item for item in advisories) else "UNKNOWN",
        "fixed_claims": "OBSERVED" if any("fixed_version" in item for item in advisories) else "UNKNOWN",
        "applicability": "UNKNOWN",
    }
    return AdvisoryAcquisitionResult(
        status=status,
        advisories=tuple(advisories),
        sources=tuple(sources),
        warnings=tuple(warnings),
        errors=tuple(errors),
        gaps=tuple(gaps),
        requested_vulnerabilities=references,
        resource_usage=usage,
        verification=verification,
    )


class AdvisoryAcquisition:
    """Reusable acquisition service with a fixed policy boundary."""

    def __init__(self, policy: AdvisoryAcquisitionPolicy | Mapping[str, Any] | None = None) -> None:
        self.policy = policy if isinstance(policy, AdvisoryAcquisitionPolicy) else AdvisoryAcquisitionPolicy.from_mapping(policy)

    def acquire(self, **kwargs: Any) -> AdvisoryAcquisitionResult:
        if "policy" in kwargs:
            raise AdvisoryAcquisitionError("policy is fixed on AdvisoryAcquisition; configure a new instance")
        return acquire_advisories(policy=self.policy, **kwargs)


AdvisoryAcquirer = AdvisoryAcquisition
acquire = acquire_advisories

__all__ = [
    "ADVISORY_ACQUISITION_VERSION",
    "AdvisoryAcquisition",
    "AdvisoryAcquirer",
    "AdvisoryAcquisitionError",
    "AdvisoryAcquisitionPolicy",
    "AdvisoryAcquisitionResult",
    "acquire",
    "acquire_advisories",
]
