"""Read-only inspection of supplied artifact bytes and metadata.

This adapter only reads values already present in the work package.  It never
opens a path, downloads a URL, loads a class, or executes artifact content.
"""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime
from typing import Any
from uuid import UUID
from xml.etree import ElementTree

from standalone_evidence_collector.providers.context import ResourceLimitExceededError
from standalone_evidence_collector.providers.models import (
    ObservationBatch,
    ProviderResult,
    ProviderSpec,
    ProviderWorkPackage,
    ResourceLimits,
)
from standalone_evidence_collector.serialization.canonical import canonical_bytes
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key, validate_uuid_v4


PROVIDER_ID = "artifact-inspection"
PROVIDER_VERSION = "0.1.0"
SUPPORTED_PREDICATES = (
    "artifact.url",
    "artifact.digest",
    "artifact.signature",
    "artifact.media_type",
    "component.location",
    "component.name",
    "component.namespace",
    "component.version",
    "component.ecosystem",
)

_PREDICATES = frozenset(SUPPORTED_PREDICATES)
_UUID_FIELDS = ("source_identity_id", "acquisition_event_id", "snapshot_identity_id", "content_identity_id")
_LOCATOR_KINDS = frozenset(
    {"uri", "file_path", "json_pointer", "json_path", "line_range", "byte_range", "command_output_range", "provider_record"}
)
_DIGEST_RE = re.compile(r"^(sha256|sha512|blake3):([0-9a-f]+)$")
_MEDIA_TYPES = {"jar": "application/java-archive", "pom": "application/xml"}
_RECORD_KEYS = ("artifacts", "artifact", "artifact_records", "records", "items")
_BYTE_KEYS = ("artifact_bytes", "local_artifact_bytes", "local_bytes", "content_bytes", "bytes", "content")


class ArtifactInspectionError(ValueError):
    """Supplied artifact evidence cannot be safely inspected."""

    def __init__(self, code: str, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = dict(details or {})


def _deterministic_uuid(seed: Any) -> str:
    digest = bytearray(hashlib.sha256(canonical_bytes({"provider": PROVIDER_ID, "seed": seed})).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(digest)))


def _string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ArtifactInspectionError("SCHEMA_FAILED", f"{field} must be a non-empty string")
    return value


def _uuid(value: Any, field: str) -> str:
    try:
        validate_uuid_v4(value, field=field)
    except ValueError as exc:
        raise ArtifactInspectionError("INVALID_REQUEST", str(exc)) from exc
    return value


def _timestamp(value: Any, field: str) -> str:
    value = _string(value, field)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ArtifactInspectionError("INVALID_REQUEST", f"{field} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ArtifactInspectionError("INVALID_REQUEST", f"{field} must include an explicit UTC offset")
    return value


def _locator(value: Any, default: str) -> dict[str, Any]:
    if value is None:
        return {"kind": "provider_record", "value": default}
    if not isinstance(value, Mapping):
        raise ArtifactInspectionError("INVALID_REQUEST", "provenance locator must be a mapping")
    if set(value) - {"kind", "value", "start", "end", "fragment"}:
        raise ArtifactInspectionError("INVALID_REQUEST", "provenance locator contains unsupported fields")
    kind = value.get("kind")
    if kind not in _LOCATOR_KINDS:
        raise ArtifactInspectionError("INVALID_REQUEST", "provenance locator kind is unsupported")
    result = {"kind": kind, "value": _string(value.get("value"), "provenance locator value")}
    if kind in {"line_range", "byte_range", "command_output_range"}:
        for name in ("start", "end"):
            if not isinstance(value.get(name), int) or value[name] < 0:
                raise ArtifactInspectionError("INVALID_REQUEST", f"provenance locator {name} must be non-negative")
            result[name] = value[name]
    elif "start" in value or "end" in value:
        raise ArtifactInspectionError("INVALID_REQUEST", "provenance locator range is unsupported for this kind")
    if "fragment" in value:
        result["fragment"] = _string(value["fragment"], "provenance locator fragment")
    return result


def _evidence_refs(value: Any, field: str) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)) or not value:
        raise ArtifactInspectionError("INVALID_REQUEST", f"{field} must be a non-empty sequence")
    result = tuple(_uuid(item, f"{field}[{index}]") for index, item in enumerate(value))
    if len(result) != len(set(result)):
        raise ArtifactInspectionError("INVALID_REQUEST", f"{field} must not contain duplicates")
    return result


def _provenance(inputs: Mapping[str, Any], record: Mapping[str, Any], index: int) -> tuple[dict[str, Any], tuple[str, ...]]:
    # Artifact evidence is independently acquired.  The work-package
    # provenance belongs to its caller (typically scanner evidence) and must
    # never fill missing artifact lineage.
    raw = record.get("provenance", record.get("source_provenance"))
    if not isinstance(raw, Mapping):
        raise ArtifactInspectionError("INVALID_REQUEST", "artifact inspection requires provenance")
    values = dict(raw)
    for field in _UUID_FIELDS:
        _uuid(values.get(field), f"provenance.{field}")
    observed_at = values.get("observed_at", record.get("observed_at", inputs.get("observed_at")))
    observed_at = _timestamp(observed_at, "provenance.observed_at")
    refs = values.get("evidence_reference_ids", values.get("evidence_references"))
    if refs is None:
        refs = record.get("evidence_reference_ids", record.get("evidence_references"))
    evidence = _evidence_refs(refs, "evidence_reference_ids")
    locator = values.get("locator", record.get("locator"))
    return (
        {
            **{field: values[field] for field in _UUID_FIELDS},
            "observed_at": observed_at,
            "locator": _locator(locator, f"artifacts[{index}]"),
        },
        evidence,
    )


def _mapping_value(mapping: Mapping[str, Any], names: tuple[str, ...]) -> Any:
    folded = {str(key).casefold(): value for key, value in mapping.items()}
    for name in names:
        if name.casefold() in folded:
            return folded[name.casefold()]
    return None


def _select(sources: tuple[tuple[Mapping[str, Any], str], ...], names: tuple[str, ...], field: str) -> tuple[Any, str | None]:
    for source, source_kind in sources:
        values = []
        for name in names:
            value = _mapping_value(source, (name,))
            if value is not None:
                values.append(value)
        if values:
            if any(value != values[0] for value in values[1:]):
                raise ArtifactInspectionError("SCHEMA_FAILED", f"artifact metadata contains contradictory {field}")
            return values[0], source_kind
    return None, None


def _parse_manifest(value: Any, limit: int) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, bytes):
        if len(value) > limit:
            raise ArtifactInspectionError("POLICY_BLOCKED", "manifest exceeds max_snapshot_bytes")
        try:
            value = value.decode("iso-8859-1")
        except UnicodeDecodeError as exc:
            raise ArtifactInspectionError("PARSE_FAILED", "manifest could not be decoded") from exc
    if not isinstance(value, str):
        raise ArtifactInspectionError("SCHEMA_FAILED", "manifest must be a mapping, text, or bytes")
    if len(value.encode("utf-8")) > limit:
        raise ArtifactInspectionError("POLICY_BLOCKED", "manifest exceeds max_snapshot_bytes")
    result: dict[str, str] = {}
    current: str | None = None
    for line in value.splitlines():
        if line.startswith(" ") and current is not None:
            result[current] += line[1:]
            continue
        if not line.strip():
            current = None
            continue
        if ":" not in line:
            raise ArtifactInspectionError("PARSE_FAILED", "manifest contains a malformed line")
        key, item = line.split(":", 1)
        current = _string(key, "manifest key")
        result[current] = item.lstrip()
    return result


def _parse_pom(value: Any, limit: int) -> tuple[Mapping[str, Any], bool]:
    if isinstance(value, Mapping):
        value = value.get("project", value)
        if not isinstance(value, Mapping):
            raise ArtifactInspectionError("SCHEMA_FAILED", "POM project metadata must be a mapping")
        return dict(value), True
    if isinstance(value, bytes):
        if len(value) > limit:
            raise ArtifactInspectionError("POLICY_BLOCKED", "POM exceeds max_snapshot_bytes")
        try:
            value = value.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ArtifactInspectionError("PARSE_FAILED", "POM could not be decoded as UTF-8") from exc
    if not isinstance(value, str):
        raise ArtifactInspectionError("SCHEMA_FAILED", "POM metadata must be a mapping, text, or bytes")
    if len(value.encode("utf-8")) > limit:
        raise ArtifactInspectionError("POLICY_BLOCKED", "POM exceeds max_snapshot_bytes")
    lowered = value.casefold()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise ArtifactInspectionError("POLICY_BLOCKED", "POM DTD/entity content is not accepted")
    try:
        root = ElementTree.fromstring(value)
    except ElementTree.ParseError as exc:
        raise ArtifactInspectionError("PARSE_FAILED", f"POM XML could not be parsed: {exc}") from exc
    result: dict[str, str] = {}
    for child in list(root):
        name = child.tag.rsplit("}", 1)[-1]
        if name in {"groupId", "artifactId", "version", "packaging", "url"} and child.text:
            result[name] = child.text.strip()
    return result, True


def _raw_bytes(record: Mapping[str, Any], limit: int) -> bytes | None:
    for name in _BYTE_KEYS:
        if name not in record:
            continue
        value = record[name]
        if isinstance(value, bytearray):
            value = bytes(value)
        if not isinstance(value, bytes):
            raise ArtifactInspectionError("SCHEMA_FAILED", f"{name} must contain bytes")
        if len(value) > limit:
            raise ArtifactInspectionError("POLICY_BLOCKED", "artifact bytes exceed max_snapshot_bytes")
        return value
    return None


def _jar_manifest(raw: bytes, limit: int) -> Mapping[str, Any] | None:
    if not raw.startswith(b"PK"):
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            info = next((item for item in archive.infolist() if item.filename.casefold() == "meta-inf/manifest.mf"), None)
            if info is None:
                return None
            if info.file_size > limit:
                raise ArtifactInspectionError("POLICY_BLOCKED", "JAR manifest exceeds max_snapshot_bytes")
            return _parse_manifest(archive.read(info), limit)
    except ArtifactInspectionError:
        raise
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        raise ArtifactInspectionError("PARSE_FAILED", f"JAR bytes could not be inspected: {exc}") from exc


def _records(inputs: Mapping[str, Any], limit: int) -> tuple[Mapping[str, Any], ...]:
    container: Any = None
    for key in (*_RECORD_KEYS, "manifest_records"):
        if key in inputs:
            container = inputs[key]
            break
    if container is None:
        container = inputs if any(key in inputs for key in (*_BYTE_KEYS, "pom", "pom_metadata", "jar_metadata", "jar", "manifest", "metadata", "url", "digest")) else None
    if isinstance(container, Mapping):
        raw_records: Any = container.get("records", container)
    else:
        raw_records = container
    if isinstance(raw_records, Mapping):
        raw_records = (raw_records,)
    if not isinstance(raw_records, (list, tuple)) or not raw_records:
        raise ArtifactInspectionError("INVALID_REQUEST", "artifact inspection requires bounded artifact records")
    if len(raw_records) > limit:
        raise ArtifactInspectionError("POLICY_BLOCKED", "artifact records exceed max_candidates")
    result = []
    for index, record in enumerate(raw_records):
        if not isinstance(record, Mapping):
            raise ArtifactInspectionError("SCHEMA_FAILED", f"artifact records[{index}] must be a mapping")
        result.append(deepcopy(dict(record)))
    return tuple(result)


def _content_size(value: Any) -> int:
    if isinstance(value, (bytes, bytearray)):
        return len(value)
    if isinstance(value, str):
        return len(value.encode("utf-8"))
    if isinstance(value, Mapping):
        return sum(len(str(key).encode("utf-8")) + _content_size(child) for key, child in value.items())
    if isinstance(value, (list, tuple)):
        return sum(_content_size(child) for child in value)
    return 0


def _digest(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        algorithm = value.get("algorithm")
        digest_value = value.get("value")
        if not isinstance(algorithm, str) or not isinstance(digest_value, str):
            raise ArtifactInspectionError("SCHEMA_FAILED", "artifact digest mapping is malformed")
        value = f"{algorithm}:{digest_value}"
    if not isinstance(value, str):
        raise ArtifactInspectionError("SCHEMA_FAILED", "artifact digest must be text or a mapping")
    match = _DIGEST_RE.fullmatch(value.casefold())
    if not match or len(match.group(2)) != {"sha256": 64, "sha512": 128, "blake3": 64}[match.group(1)]:
        raise ArtifactInspectionError("SCHEMA_FAILED", "artifact digest is malformed")
    return {"value_type": "digest", "value": {"algorithm": match.group(1), "encoding": "hex", "value": match.group(2)}}


def _subject(record: Mapping[str, Any], component: Mapping[str, Any], artifact_url: str | None, index: int) -> tuple[str | None, dict[str, Any] | None, str]:
    supplied = next((record[name] for name in ("component_ref", "component_id", "subject_ref") if name in record), None)
    if supplied is not None:
        subject_ref = _uuid(supplied, "artifact record component_ref")
        return subject_ref, None, subject_ref
    material = dict(component)
    if not material and artifact_url:
        material = {"artifact_url": artifact_url}
    if not material:
        material = {"record_index": index}
    subject_kind = "candidate" if record.get("identity_role") == "candidate" else "component"
    proposal = {
        "discovery_ref": _deterministic_uuid({"subject_kind": subject_kind, "material": material}),
        "subject_kind": subject_kind,
        "attributes": deepcopy(material),
    }
    return None, proposal, proposal["discovery_ref"]


def _warning(code: str, message: str, *, task_id: str, attempt_id: str, observed_at: str) -> dict[str, Any]:
    return {
        "warning_id": _deterministic_uuid({"kind": "warning", "task_id": task_id, "attempt_id": attempt_id, "code": code, "message": message, "observed_at": observed_at}),
        "code": code,
        "message": message,
        "occurred_at": observed_at,
        "task_id": task_id,
    }


def _failed(work_package: ProviderWorkPackage, error: ArtifactInspectionError, observed_at: str | None = None) -> ProviderResult:
    when = observed_at or "1970-01-01T00:00:00Z"
    error_record = {
        "error_id": _deterministic_uuid({"kind": "error", "task_id": work_package.task_id, "attempt_id": work_package.attempt_id, "code": error.code, "message": str(error), "details": error.details}),
        "code": error.code,
        "message": str(error),
        "severity": "error",
        "occurred_at": when,
        "task_id": work_package.task_id,
        "provider_name": PROVIDER_ID,
    }
    if error.details:
        error_record["details"] = error.details
    return ProviderResult(
        provider_result_id=_deterministic_uuid({"kind": "failed_result", "task_id": work_package.task_id, "attempt_id": work_package.attempt_id, "error": error_record}),
        task_id=work_package.task_id,
        attempt_id=work_package.attempt_id,
        provider_name=PROVIDER_ID,
        provider_version=PROVIDER_VERSION,
        status="FAILED",
        output=ObservationBatch(()),
        raw_snapshot_ids=(),
        errors=(error_record,),
    )


class ArtifactInspectionProvider:
    """Inspect supplied artifact evidence without filesystem or network access."""

    def collect(self, context: Any, work_package: ProviderWorkPackage) -> ProviderResult:
        observed_at: str | None = None
        try:
            requested = tuple(work_package.requested_predicates)
            unsupported = sorted(set(requested) - _PREDICATES)
            if unsupported:
                raise ArtifactInspectionError("UNSUPPORTED_TASK", f"unsupported requested predicates: {unsupported}")
            if work_package.inputs.get("input_transport", "local") in {"download", "remote", "network"}:
                raise ArtifactInspectionError("POLICY_BLOCKED", "artifact inspection accepts supplied local evidence only")
            records = _records(work_package.inputs, work_package.limits.max_candidates)
            total_size = _content_size(records)
            if total_size > work_package.limits.max_snapshot_bytes - work_package.limits.used_snapshot_bytes:
                raise ArtifactInspectionError("POLICY_BLOCKED", "artifact evidence exceeds max_snapshot_bytes")
            if len(records) > work_package.limits.max_candidate_expansions - work_package.limits.used_candidate_expansions:
                raise ArtifactInspectionError("POLICY_BLOCKED", "artifact records exceed max_candidate_expansions")
            if context is not None:
                context.consume("snapshot_bytes", total_size)
                context.consume("candidates", len(records))
                context.consume("candidate_expansions", len(records))

            observations: list[dict[str, Any]] = []
            warnings: list[dict[str, Any]] = []
            observed_predicates: set[str] = set()
            warning_observed_at = "1970-01-01T00:00:00Z"
            raw_snapshot_ids: list[str] = []
            inspection_records: list[dict[str, Any]] = []
            for index, record in enumerate(records):
                provenance, evidence_refs = _provenance(work_package.inputs, record, index)
                observed_at = provenance["observed_at"]
                warning_observed_at = observed_at
                raw_snapshot_ids.append(provenance["snapshot_identity_id"])
                raw = _raw_bytes(record, work_package.limits.max_snapshot_bytes)
                metadata_sources: list[tuple[Mapping[str, Any], str]] = []
                format_kind: str | None = None
                for key, kind in (("metadata", "metadata"), ("component", "component")):
                    value = record.get(key)
                    if isinstance(value, Mapping):
                        metadata_sources.append((dict(value), kind))
                for key in ("pom_metadata", "pom"):
                    if key in record:
                        pom, _ = _parse_pom(record[key], work_package.limits.max_snapshot_bytes)
                        metadata_sources.append((pom, "pom"))
                        format_kind = "pom"
                        break
                for key in ("jar_metadata", "jar", "manifest"):
                    if key in record:
                        manifest = _parse_manifest(record[key], work_package.limits.max_snapshot_bytes)
                        metadata_sources.append((manifest, "jar"))
                        format_kind = "jar"
                        break
                if raw is not None:
                    manifest = _jar_manifest(raw, work_package.limits.max_snapshot_bytes)
                    if manifest is not None:
                        metadata_sources.append((manifest, "jar"))
                        format_kind = "jar"
                    elif raw.lstrip().startswith(b"<"):
                        pom, _ = _parse_pom(raw, work_package.limits.max_snapshot_bytes)
                        metadata_sources.append((pom, "pom"))
                        format_kind = "pom"
                sources = tuple([(record, "record"), *metadata_sources])
                artifact_url, _ = _select(((record, "record"),), ("url", "artifact_url", "download_url"), "artifact URL")
                if artifact_url is not None:
                    artifact_url = _string(artifact_url, "artifact.url")
                media_type, _ = _select(sources, ("media_type", "mime_type", "content_type"), "artifact media type")
                if media_type is None and format_kind in _MEDIA_TYPES:
                    media_type = _MEDIA_TYPES[format_kind]
                if media_type is not None:
                    media_type = _string(media_type, "artifact.media_type")
                supplied_digest, digest_kind = _select(sources, ("digest", "sha256", "sha512", "blake3"), "artifact digest")
                if supplied_digest is not None and _mapping_value(record, ("digest",)) is None:
                    digest_field = next((name for name in ("sha256", "sha512", "blake3") if _mapping_value(record, (name,)) is not None), None)
                    if digest_field is not None:
                        supplied_digest = f"{digest_field}:{_mapping_value(record, (digest_field,))}"
                digest_value = _digest(supplied_digest) if supplied_digest is not None else None
                digest_source = "unknown"
                if raw is not None:
                    computed = hashlib.sha256(raw).hexdigest()
                    computed_value = {"value_type": "digest", "value": {"algorithm": "sha256", "encoding": "hex", "value": computed}}
                    if digest_value is not None and digest_value != computed_value:
                        raise ArtifactInspectionError("CONTENT_MISMATCH", f"artifact record {index} digest does not match supplied bytes")
                    digest_value = computed_value
                    digest_source = "computed_local_content"
                elif digest_value is not None:
                    digest_source = f"supplied_{digest_kind or 'record'}"
                signature, _ = _select(sources, ("signature", "signature_value", "publisher_signature"), "artifact signature")
                if signature is not None:
                    signature = _string(signature, "artifact.signature")
                component_sources = sources
                name, _ = _select(component_sources, ("name", "component_name", "artifactId", "artifact_id", "Implementation-Title"), "component.name")
                namespace, _ = _select(component_sources, ("namespace", "component_namespace", "groupId", "group_id", "Implementation-Vendor-Id"), "component.namespace")
                version, _ = _select(component_sources, ("version", "component_version", "Implementation-Version"), "component.version")
                ecosystem, _ = _select(component_sources, ("ecosystem", "component_ecosystem", "origin"), "component.ecosystem")
                if ecosystem is None and any(kind == "pom" for _, kind in sources):
                    ecosystem = "maven"
                for field, value in (("name", name), ("namespace", namespace), ("version", version), ("ecosystem", ecosystem)):
                    if value is not None:
                        _string(value, f"component.{field}")
                location, _ = _select(
                    ((record.get("component"), "component"), (record, "record")) if isinstance(record.get("component"), Mapping) else ((record, "record"),),
                    ("location", "path", "local_path", "artifact_path"),
                    "component.location",
                )
                if location is not None:
                    location = _string(location, "component.location")
                component_material = {field: value for field, value in (("name", name), ("namespace", namespace), ("version", version), ("ecosystem", ecosystem), ("location", location)) if value is not None}
                subject_ref, proposal, subject_token = _subject(record, component_material, artifact_url, index)
                values = {
                    "artifact.url": (artifact_url, "url", None),
                    "artifact.digest": (digest_value, "digest", "local content hash" if digest_source == "computed_local_content" else "supplied record digest"),
                    "artifact.signature": (signature, "signature", "publisher signature supplied; authenticity not verified" if signature else None),
                    "artifact.media_type": (media_type, "media_type", None),
                    "component.location": (location, "location", "filesystem location; not component origin" if location else None),
                    "component.name": (name, "name", None),
                    "component.namespace": (namespace, "namespace", None),
                    "component.version": (version, "version", None),
                    "component.ecosystem": (ecosystem, "ecosystem", None),
                }
                record_authenticity = "INCONCLUSIVE" if signature is not None else "NOT_CHECKED"
                inspection_records.append({
                    "record_index": index,
                    "local_content_hash_status": "PASSED" if raw is not None else ("NOT_CHECKED" if digest_value is None else "INCONCLUSIVE"),
                    "digest_source": digest_source,
                    "publisher_authenticity_status": record_authenticity,
                    "signature_supplied": signature is not None,
                    "executed": False,
                    "network_accessed": False,
                })
                for predicate in requested:
                    value, field, note = values[predicate]
                    if value is None:
                        continue
                    observed_predicates.add(predicate)
                    locator_map = record.get("source_locators", work_package.inputs.get("source_locators"))
                    locator_value = None
                    if isinstance(locator_map, Mapping):
                        locator_value = locator_map.get(predicate, locator_map.get(field, locator_map.get("default")))
                    locator = _locator(locator_value, f"artifacts[{index}].{field}")
                    observation = {
                        "observation_id": _deterministic_uuid({"kind": "observation", "task_id": work_package.task_id, "attempt_id": work_package.attempt_id, "predicate": predicate, "subject": subject_token, "value": value, "provenance": provenance, "evidence": evidence_refs}),
                        "observation_key": deterministic_hash_key({"predicate": predicate, "subject": subject_token, "value": value}, key_type="observation"),
                        "predicate": predicate,
                        "value": value if isinstance(value, Mapping) and "value_type" in value else {"value_type": "version" if predicate == "component.version" else "string", "value": value},
                        "status": "OBSERVED",
                        "observed_at": observed_at,
                        "origin_attempt_id": work_package.attempt_id,
                        "provenance": {**{field_name: provenance[field_name] for field_name in _UUID_FIELDS}, "locator": locator},
                        "evidence_references": list(evidence_refs),
                    }
                    if subject_ref is not None:
                        observation["subject_ref"] = subject_ref
                    else:
                        observation["subject_proposal"] = deepcopy(proposal)
                    if note:
                        observation["notes"] = note
                    observations.append(observation)

            for predicate in requested:
                if predicate not in observed_predicates:
                    warnings.append(_warning("UNKNOWN_VALUE", f"artifact evidence is missing {predicate}", task_id=work_package.task_id, attempt_id=work_package.attempt_id, observed_at=warning_observed_at))
            authenticity = "INCONCLUSIVE" if any(item["signature_supplied"] for item in inspection_records) else "NOT_CHECKED"
            status = "PARTIAL" if warnings else "COLLECTED"
            metadata = {
                "record_count": len(records),
                "authenticity_status": authenticity,
                "local_content_hash_status": "PASSED" if any(item["local_content_hash_status"] == "PASSED" for item in inspection_records) else "NOT_CHECKED",
                "records": inspection_records,
            }
            return ProviderResult(
                provider_result_id=_deterministic_uuid({"kind": "provider_result", "task_id": work_package.task_id, "attempt_id": work_package.attempt_id, "status": status, "observations": observations, "warnings": warnings, "metadata": metadata}),
                task_id=work_package.task_id,
                attempt_id=work_package.attempt_id,
                provider_name=PROVIDER_ID,
                provider_version=PROVIDER_VERSION,
                status=status,
                output=ObservationBatch(tuple(observations)),
                raw_snapshot_ids=tuple(dict.fromkeys(raw_snapshot_ids)),
                warnings=tuple(warnings),
                collection_metadata=metadata,
            )
        except ArtifactInspectionError as exc:
            return _failed(work_package, exc, observed_at)
        except ResourceLimitExceededError as exc:
            return _failed(work_package, ArtifactInspectionError("POLICY_BLOCKED", str(exc)), observed_at)
        except Exception as exc:
            return _failed(work_package, ArtifactInspectionError("INTERNAL_ERROR", f"artifact inspection failed: {exc}"), observed_at)


def create_provider_spec() -> ProviderSpec:
    return ProviderSpec(
        provider_id=PROVIDER_ID,
        provider_version=PROVIDER_VERSION,
        provider_kind="artifact",
        provider=ArtifactInspectionProvider(),
        supported_predicates=SUPPORTED_PREDICATES,
        capabilities=("artifact.inspection",),
        allowed_operations=frozenset(),
        read_only=True,
        timeout_seconds=1,
    )


ARTIFACT_INSPECTION_SPEC = create_provider_spec()
provider_spec = create_provider_spec
artifact_inspection_specification = create_provider_spec
ArtifactInspectionAdapter = ArtifactInspectionProvider
ArtifactInspection = ArtifactInspectionProvider

__all__ = [
    "ArtifactInspection",
    "ArtifactInspectionAdapter",
    "ArtifactInspectionError",
    "ArtifactInspectionProvider",
    "ARTIFACT_INSPECTION_SPEC",
    "PROVIDER_ID",
    "PROVIDER_VERSION",
    "SUPPORTED_PREDICATES",
    "artifact_inspection_specification",
    "create_provider_spec",
    "provider_spec",
]
