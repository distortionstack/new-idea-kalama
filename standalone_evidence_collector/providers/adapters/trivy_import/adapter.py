"""Read-only, deterministic Trivy JSON importer.

The adapter accepts only a supplied JSON document.  It never invokes Trivy,
opens a path, performs network I/O, or mutates identity/storage state.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from typing import Any, Mapping
from uuid import UUID

from packageurl import PackageURL

from standalone_evidence_collector.providers.context import ResourceLimitExceededError
from standalone_evidence_collector.providers.models import (
    ObservationBatch,
    ProviderResult,
    ProviderSpec,
    ProviderWorkPackage,
    ResourceLimits,
)
from standalone_evidence_collector.serialization.canonical import canonical_bytes
from standalone_evidence_collector.validation.identifiers import (
    deterministic_hash_key,
    validate_uuid_v4,
)


PROVIDER_ID = "trivy-import"
PROVIDER_VERSION = "0.1.0"
SUPPORTED_PREDICATES = (
    "target.image.reference",
    "target.image.digest",
    "target.os.name",
    "target.os.version",
    "target.architecture",
    "component.ecosystem",
    "component.namespace",
    "component.name",
    "component.version",
    "component.purl",
    "component.location",
    "vulnerability.id",
    "vulnerability.affected_range",
    "vulnerability.fixed_version",
    "scanner.finding",
    "package.installed_version",
)

_UUID_FIELDS = (
    "source_identity_id",
    "acquisition_event_id",
    "snapshot_identity_id",
    "content_identity_id",
)
_DANGEROUS_KEYS = {
    "binary",
    "binary_content",
    "code",
    "command",
    "commands",
    "diff",
    "diff_content",
    "dockerfile",
    "executable",
    "executable_content",
    "patch",
    "patches",
    "payload",
    "payload_content",
    "script",
    "scripts",
    "source_code",
}
_DANGEROUS_MARKERS = ("#!/", "diff --git", "begin patch", "--- a/", "+++ b/")
_OS_TARGET_RE = re.compile(r"\(([^()\s]+)(?:\s+([^()]+))?\)\s*$")
_DIGEST_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
_DEFAULT_TIME = "1970-01-01T00:00:00Z"


class _ImportError(ValueError):
    def __init__(self, code: str, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = dict(details or {})


def _selection(inputs: Mapping[str, Any]) -> set[str]:
    value = inputs.get("finding_selection", ())
    if isinstance(value, str):
        return {value}
    if isinstance(value, Mapping):
        value = value.get("vulnerability_ids", value.get("cves", value.get("cve", ())))
        if isinstance(value, str):
            return {value}
    return {item for item in value or () if isinstance(item, str)}


def _selected_component(inputs: Mapping[str, Any]) -> Mapping[str, str] | None:
    selection = inputs.get("finding_selection")
    if not isinstance(selection, Mapping) or not isinstance(selection.get("component_name"), str):
        return None
    return {key: selection[key] for key in ("component_name", "installed_version", "purl") if isinstance(selection.get(key), str)}


def _target_match(vulnerability: Mapping[str, Any], target: Mapping[str, str] | None) -> bool:
    if target is None:
        return True
    if vulnerability.get("PkgName") != target["component_name"]:
        return False
    if "installed_version" in target and vulnerability.get("InstalledVersion") != target["installed_version"]:
        return False
    identifier = vulnerability.get("PkgIdentifier")
    purl = identifier.get("PURL") if isinstance(identifier, Mapping) else None
    return "purl" not in target or purl == target["purl"]


def _deterministic_uuid(value: Any) -> str:
    raw = bytearray(hashlib.sha256(canonical_bytes(value)).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(raw)))


def _typed_string(value: str, *, version: bool = False) -> dict[str, Any]:
    return {"value_type": "version" if version else "string", "value": value}


def _typed_digest(value: str) -> dict[str, Any]:
    match = _DIGEST_RE.fullmatch(value)
    if not match:
        raise _ImportError("SCHEMA_FAILED", "Trivy ArtifactID is not a sha256 digest")
    return {"value_type": "digest", "value": {"algorithm": "sha256", "encoding": "hex", "value": match.group(1)}}


def _json_pointer(*parts: int | str) -> str:
    escaped = (str(part).replace("~", "~0").replace("/", "~1") for part in parts)
    return "/" + "/".join(escaped)


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _contains_embedded_content(value: Any) -> bool:
    if isinstance(value, Mapping):
        for key, child in value.items():
            # Trivy image metadata contains build history and command strings as data.
            if str(key).casefold() == "metadata":
                continue
            if str(key).casefold() in _DANGEROUS_KEYS:
                return True
            if _contains_embedded_content(child):
                return True
    elif isinstance(value, list):
        return any(_contains_embedded_content(child) for child in value)
    elif isinstance(value, str):
        lowered = value.casefold()
        return any(marker in lowered for marker in _DANGEROUS_MARKERS)
    return False


def _is_uuid(value: Any, field: str) -> None:
    try:
        validate_uuid_v4(value, field=field)
    except ValueError as exc:
        raise _ImportError("INVALID_REQUEST", str(exc)) from exc


def _provenance(inputs: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    raw = inputs.get("provenance", inputs.get("source_provenance"))
    if not isinstance(raw, Mapping):
        raise _ImportError("INVALID_REQUEST", "Trivy import requires observation provenance")
    provenance = dict(raw)
    for field in _UUID_FIELDS:
        _is_uuid(provenance.get(field), f"provenance.{field}")
    observed_at = provenance.get("observed_at", inputs.get("observed_at"))
    if not isinstance(observed_at, str) or not observed_at:
        raise _ImportError("INVALID_REQUEST", "Trivy import requires provenance.observed_at")
    try:
        datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise _ImportError("INVALID_REQUEST", "provenance.observed_at must be an ISO-8601 timestamp") from exc
    evidence = provenance.get("evidence_reference_ids", inputs.get("evidence_reference_ids"))
    if evidence is None:
        evidence = provenance.get("evidence_references", inputs.get("evidence_references"))
    if not isinstance(evidence, (list, tuple)) or not evidence:
        raise _ImportError("INVALID_REQUEST", "Trivy import requires evidence reference ids")
    evidence_ids: list[str] = []
    for index, item in enumerate(evidence):
        if isinstance(item, Mapping):
            item = item.get("evidence_reference_id")
        _is_uuid(item, f"provenance.evidence_reference_ids[{index}]")
        evidence_ids.append(item)
    if len(evidence_ids) != len(set(evidence_ids)):
        raise _ImportError("INVALID_REQUEST", "evidence reference ids must be unique")
    source_locators = inputs.get("source_locators", provenance.get("source_locators"))
    if source_locators is None:
        source_locators = inputs.get("source_locator", provenance.get("locator", {}))
    if not isinstance(source_locators, Mapping):
        raise _ImportError("INVALID_REQUEST", "source_locators must be a mapping")
    return (
        {
            "source_identity_id": provenance["source_identity_id"],
            "acquisition_event_id": provenance["acquisition_event_id"],
            "snapshot_identity_id": provenance["snapshot_identity_id"],
            "content_identity_id": provenance["content_identity_id"],
            "observed_at": observed_at,
            "evidence_reference_ids": tuple(evidence_ids),
        },
        dict(source_locators),
    )


def _locator(pointer: str, source_locators: Mapping[str, Any]) -> dict[str, Any]:
    supplied = source_locators.get(pointer)
    if supplied is None:
        supplied = source_locators.get("default")
    if supplied is None:
        supplied = {"kind": "json_pointer", "value": pointer}
    if not isinstance(supplied, Mapping):
        raise _ImportError("INVALID_REQUEST", f"source locator for {pointer} must be a mapping")
    result = dict(supplied)
    if result.get("kind") not in {"uri", "file_path", "json_pointer", "json_path", "line_range", "byte_range", "command_output_range", "provider_record"}:
        raise _ImportError("INVALID_REQUEST", f"source locator for {pointer} has unsupported kind")
    if not isinstance(result.get("value"), str) or not result["value"]:
        raise _ImportError("INVALID_REQUEST", f"source locator for {pointer} has no value")
    if result["kind"] in {"line_range", "byte_range", "command_output_range"} and (
        not isinstance(result.get("start"), int) or not isinstance(result.get("end"), int)
    ):
        raise _ImportError("INVALID_REQUEST", f"source locator for {pointer} lacks range")
    return result


def _document(inputs: Mapping[str, Any], limits: ResourceLimits) -> tuple[dict[str, Any], bytes]:
    value = inputs.get("document")
    if value is None:
        for name in ("raw_document", "document_bytes", "trivy_json", "trivy_document"):
            if name in inputs:
                value = inputs[name]
                break
    if isinstance(value, bytes):
        raw = value
        _check_declared_limits(limits, len(raw), inputs)
        try:
            parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_pairs)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise _ImportError("PARSE_FAILED", f"Trivy JSON could not be parsed: {exc}") from exc
    elif isinstance(value, str):
        raw = value.encode("utf-8")
        _check_declared_limits(limits, len(raw), inputs)
        try:
            parsed = json.loads(value, object_pairs_hook=_reject_duplicate_pairs)
        except json.JSONDecodeError as exc:
            raise _ImportError("PARSE_FAILED", f"Trivy JSON could not be parsed: {exc}") from exc
    elif isinstance(value, Mapping):
        parsed = dict(value)
        try:
            raw = canonical_bytes(parsed)
        except (TypeError, ValueError) as exc:
            raise _ImportError("SCHEMA_FAILED", f"Trivy document is not canonical JSON: {exc}") from exc
        _check_declared_limits(limits, len(raw), inputs)
    else:
        raise _ImportError("INVALID_REQUEST", "Trivy import requires document bytes, text, or mapping")
    if not isinstance(parsed, dict):
        raise _ImportError("SCHEMA_FAILED", "Trivy document must be a JSON object")
    return parsed, raw


def _validate_document(document: Mapping[str, Any], limits: ResourceLimits, selection: set[str] | None = None, target: Mapping[str, str] | None = None) -> None:
    inspected = document
    if selection:
        inspected = dict(document)
        inspected["Results"] = []
        for result in document.get("Results", ()):
            if not isinstance(result, Mapping):
                inspected["Results"].append(result)
                continue
            scoped = dict(result)
            scoped["Vulnerabilities"] = [
                vulnerability
                for vulnerability in result.get("Vulnerabilities", ()) or ()
                if isinstance(vulnerability, Mapping)
                and vulnerability.get("VulnerabilityID") in selection
                and _target_match(vulnerability, target)
            ]
            inspected["Results"].append(scoped)
    if _contains_embedded_content(inspected):
        raise _ImportError("POLICY_BLOCKED", "Trivy document contains executable or patch content")
    if document.get("SchemaVersion") != 2:
        raise _ImportError("SCHEMA_FAILED", "Trivy SchemaVersion must be 2")
    if not isinstance(document.get("Results"), list):
        raise _ImportError("SCHEMA_FAILED", "Trivy Results must be an array")
    _preflight_collection_counts(document["Results"], limits, selection)
    for index, result in enumerate(document["Results"]):
        if not isinstance(result, Mapping):
            raise _ImportError("SCHEMA_FAILED", f"Trivy Results[{index}] must be an object")
        for field in ("Target", "Class", "Type"):
            if field in result and not isinstance(result[field], str):
                raise _ImportError("SCHEMA_FAILED", f"Trivy Results[{index}].{field} must be a string")
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is not None and not isinstance(vulnerabilities, list):
            raise _ImportError("SCHEMA_FAILED", f"Trivy Results[{index}].Vulnerabilities must be an array")
        for vuln_index, vulnerability in enumerate(vulnerabilities or ()):
            if not isinstance(vulnerability, Mapping):
                raise _ImportError("SCHEMA_FAILED", f"Trivy vulnerability {index}/{vuln_index} must be an object")
            for field in ("VulnerabilityID", "PkgName", "InstalledVersion"):
                if field not in vulnerability or not isinstance(vulnerability[field], str) or not vulnerability[field]:
                    raise _ImportError("SCHEMA_FAILED", f"Trivy vulnerability {index}/{vuln_index} lacks {field}")
            for field in ("FixedVersion", "AffectedRange", "VulnerableVersions"):
                if field in vulnerability and vulnerability[field] is not None and not isinstance(vulnerability[field], str):
                    raise _ImportError("SCHEMA_FAILED", f"Trivy vulnerability {index}/{vuln_index}.{field} must be a string")
            identifier = vulnerability.get("PkgIdentifier")
            if identifier is not None and (
                not isinstance(identifier, Mapping)
                or ("PURL" in identifier and not isinstance(identifier["PURL"], str))
            ):
                raise _ImportError("SCHEMA_FAILED", f"Trivy vulnerability {index}/{vuln_index}.PkgIdentifier is malformed")
    for field in ("ArtifactName", "ArtifactID"):
        if field in document and document[field] is not None and not isinstance(document[field], str):
            raise _ImportError("SCHEMA_FAILED", f"Trivy {field} must be a string")
    metadata = document.get("Metadata")
    if metadata is not None and not isinstance(metadata, Mapping):
        raise _ImportError("SCHEMA_FAILED", "Trivy Metadata must be an object")
    if isinstance(metadata, Mapping):
        for field in ("OS", "ImageConfig"):
            if field in metadata and metadata[field] is not None and not isinstance(metadata[field], Mapping):
                raise _ImportError("SCHEMA_FAILED", f"Trivy Metadata.{field} must be an object")


def _subject(kind: str, attributes: Mapping[str, Any], material: Any) -> dict[str, Any]:
    return {
        "discovery_ref": _deterministic_uuid({"kind": kind, "material": material}),
        "subject_kind": kind,
        "attributes": dict(attributes),
    }


class TrivyImportAdapter:
    """Provider implementation for a pre-existing Trivy JSON artifact."""

    def collect(self, context: Any, work_package: ProviderWorkPackage) -> ProviderResult:
        observed_at = work_package.inputs.get("observed_at", _DEFAULT_TIME)
        try:
            provenance, source_locators = _provenance(work_package.inputs)
            observed_at = provenance["observed_at"]
            document, raw = _document(work_package.inputs, work_package.limits)
            _validate_document(document, work_package.limits, _selection(work_package.inputs), _selected_component(work_package.inputs))
            _enforce_limits(context, work_package.limits, len(raw), work_package.inputs)
            counts = _collection_counts(document["Results"], work_package.limits, _selection(work_package.inputs))
            _consume_collection_counts(context, counts)
            observations = _observations(document, provenance, source_locators, work_package)
            result = ProviderResult(
                provider_result_id=_deterministic_uuid({"provider": PROVIDER_ID, "task": work_package.task_id, "attempt": work_package.attempt_id, "document": raw.decode("utf-8", "replace")}),
                task_id=work_package.task_id,
                attempt_id=work_package.attempt_id,
                provider_name=PROVIDER_ID,
                provider_version=PROVIDER_VERSION,
                status="COLLECTED",
                output=ObservationBatch(tuple(observations)),
                raw_snapshot_ids=(provenance["snapshot_identity_id"],),
                elapsed_seconds=0.0,
                collection_metadata={
                    "input_bytes": len(raw),
                    "schema_version": 2,
                    "result_count": counts["results"],
                    "candidate_count": counts["candidates"],
                    "candidate_expansion_count": counts["expansions"],
                },
            )
            return result
        except _ImportError as exc:
            return _failed_result(work_package, exc.code, str(exc), observed_at, exc.details)
        except ResourceLimitExceededError as exc:
            return _failed_result(work_package, "POLICY_BLOCKED", str(exc), observed_at, {})
        except Exception as exc:
            return _failed_result(work_package, "INTERNAL_ERROR", f"Trivy import failed: {exc}", observed_at, {})


def _check_declared_limits(limits: ResourceLimits, size: int, inputs: Mapping[str, Any]) -> None:
    if size > limits.max_snapshot_bytes - limits.used_snapshot_bytes:
        raise _ImportError("POLICY_BLOCKED", "Trivy document exceeds max_snapshot_bytes", details={"size": size, "limit": limits.max_snapshot_bytes})
    transport = inputs.get("input_transport", inputs.get("source_kind", "fixture"))
    if transport in {"download", "remote"} and limits.max_download_bytes and size > limits.max_download_bytes - limits.used_download_bytes:
        raise _ImportError("POLICY_BLOCKED", "Trivy document exceeds max_download_bytes", details={"size": size, "limit": limits.max_download_bytes})


def _enforce_limits(context: Any, limits: ResourceLimits, size: int, inputs: Mapping[str, Any]) -> None:
    _check_declared_limits(limits, size, inputs)
    transport = inputs.get("input_transport", inputs.get("source_kind", "fixture"))
    if context is not None:
        context.consume("snapshot_bytes", size)
        if transport in {"download", "remote"}:
            context.consume("download_bytes", size)


def _preflight_collection_counts(results: list[Any], limits: ResourceLimits, selection: set[str] | None = None) -> None:
    expansion_limit = limits.max_candidate_expansions - limits.used_candidate_expansions
    if len(results) > expansion_limit:
        raise _ImportError(
            "POLICY_BLOCKED",
            "Trivy Results exceed max_candidate_expansions",
            details={"count": len(results), "limit": limits.max_candidate_expansions},
        )
    candidate_limit = limits.max_candidates - limits.used_candidates
    candidate_rows = 0
    for result in results:
        if isinstance(result, Mapping):
            vulnerabilities = result.get("Vulnerabilities")
            if isinstance(vulnerabilities, list):
                candidate_rows += sum(1 for item in vulnerabilities if not selection or item.get("VulnerabilityID") in selection)
                if candidate_rows > candidate_limit:
                    raise _ImportError(
                        "POLICY_BLOCKED",
                        "Trivy vulnerabilities exceed max_candidates",
                        details={"count": candidate_rows, "limit": limits.max_candidates},
                    )


def _collection_counts(results: list[Mapping[str, Any]], limits: ResourceLimits, selection: set[str] | None = None) -> dict[str, int]:
    candidates: set[tuple[Any, ...]] = set()
    for result in results:
        for vulnerability in result.get("Vulnerabilities") or ():
            if selection and vulnerability.get("VulnerabilityID") not in selection:
                continue
            identifier = vulnerability.get("PkgIdentifier") or {}
            purl = identifier.get("PURL") if isinstance(identifier, Mapping) else None
            candidates.add((vulnerability["PkgName"], vulnerability["InstalledVersion"], purl))
    counts = {"results": len(results), "candidates": len(candidates), "expansions": len(results)}
    if limits.used_candidates + counts["candidates"] > limits.max_candidates:
        raise _ImportError("POLICY_BLOCKED", "Trivy candidates limit exceeded", details={"count": counts["candidates"], "limit": limits.max_candidates})
    if limits.used_candidate_expansions + counts["expansions"] > limits.max_candidate_expansions:
        raise _ImportError("POLICY_BLOCKED", "Trivy candidate expansions limit exceeded", details={"count": counts["expansions"], "limit": limits.max_candidate_expansions})
    return counts


def _consume_collection_counts(context: Any, counts: Mapping[str, int]) -> None:
    if context is not None:
        context.consume("candidates", counts["candidates"])
        context.consume("candidate_expansions", counts["expansions"])


def _observations(
    document: Mapping[str, Any],
    provenance: Mapping[str, Any],
    source_locators: Mapping[str, Any],
    work_package: ProviderWorkPackage,
) -> list[dict[str, Any]]:
    requested = set(work_package.requested_predicates)
    unsupported = sorted(requested - set(SUPPORTED_PREDICATES))
    if unsupported:
        raise _ImportError("UNSUPPORTED_TASK", f"unsupported requested predicates: {unsupported}", details={"predicates": unsupported})
    records: list[tuple[str, Any, str, str, Mapping[str, Any], Any]] = []
    selection = _selection(work_package.inputs)
    component_target = _selected_component(work_package.inputs)
    artifact_name = document.get("ArtifactName")
    if isinstance(artifact_name, str) and "target.image.reference" in requested:
        records.append(("target.image.reference", _typed_string(artifact_name), "/ArtifactName", "target", {"reference": artifact_name}, artifact_name))
    artifact_id = document.get("ArtifactID")
    if isinstance(artifact_id, str) and "target.image.digest" in requested:
        records.append(("target.image.digest", _typed_digest(artifact_id), "/ArtifactID", "target", {"reference": artifact_name or ""}, artifact_id))
    metadata = document.get("Metadata") if isinstance(document.get("Metadata"), Mapping) else {}
    os_info = metadata.get("OS") if isinstance(metadata.get("OS"), Mapping) else {}
    os_name = os_info.get("Name") or os_info.get("Family")
    os_version = os_info.get("Version")
    os_name_pointer = "/Metadata/OS/Name" if "Name" in os_info else "/Metadata/OS/Family"
    os_version_pointer = "/Metadata/OS/Version"
    if not os_name or not os_version:
        for index, result in enumerate(document["Results"]):
            result_target = result.get("Target")
            if not isinstance(result_target, str):
                continue
            match = _OS_TARGET_RE.search(result_target)
            if match:
                os_name = os_name or match.group(1)
                os_version = os_version or match.group(2)
                os_name_pointer = os_name_pointer if os_name_pointer != "/Metadata/OS/Family" else _json_pointer("Results", index, "Target")
                os_version_pointer = _json_pointer("Results", index, "Target")
                break
    image_attributes = {"reference": artifact_name or ""}
    if "target.os.name" in requested and isinstance(os_name, str) and os_name:
        records.append(("target.os.name", _typed_string(os_name), os_name_pointer, "target", image_attributes, os_name))
    if "target.os.version" in requested and isinstance(os_version, str) and os_version:
        records.append(("target.os.version", _typed_string(os_version), os_version_pointer, "target", image_attributes, os_version))
    image_config = metadata.get("ImageConfig") if isinstance(metadata.get("ImageConfig"), Mapping) else {}
    architecture = image_config.get("architecture") or metadata.get("Architecture")
    if "target.architecture" in requested and isinstance(architecture, str) and architecture:
        pointer = "/Metadata/ImageConfig/architecture" if "architecture" in image_config else "/Metadata/Architecture"
        records.append(("target.architecture", _typed_string(architecture), pointer, "target", image_attributes, architecture))
    for result_index, result in enumerate(document["Results"]):
        vulnerabilities = result.get("Vulnerabilities") or []
        for vulnerability_index, vulnerability in enumerate(vulnerabilities):
            if selection and vulnerability.get("VulnerabilityID") not in selection:
                continue
            if not _target_match(vulnerability, component_target):
                continue
            base = ("Results", result_index, "Vulnerabilities", vulnerability_index)
            package_name = vulnerability["PkgName"]
            installed = vulnerability["InstalledVersion"]
            pkg_identifier = vulnerability.get("PkgIdentifier") or {}
            purl = pkg_identifier.get("PURL") if isinstance(pkg_identifier, Mapping) else None
            purl_object = None
            if isinstance(purl, str):
                try:
                    purl_object = PackageURL.from_string(purl)
                except ValueError:
                    purl_object = None
            component_name = package_name
            component_namespace = None
            component_ecosystem = result.get("Type")
            if purl_object is not None:
                component_name = purl_object.name or component_name
                component_namespace = purl_object.namespace or None
                component_ecosystem = purl_object.type or component_ecosystem
            elif isinstance(component_ecosystem, str) and component_ecosystem.casefold() == "jar":
                # Trivy reports Java archives as ``jar`` while the typed
                # package identity is Maven.
                component_ecosystem = "maven"
                if ":" in component_name:
                    component_namespace, component_name = component_name.rsplit(":", 1)
            component_ecosystem = {
                "deb": "debian",
                "dpkg": "debian",
                "apk": "alpine",
                "rpm": "redhat",
                "jar": "maven",
            }.get(str(component_ecosystem).casefold(), component_ecosystem)
            component_attributes = {"name": component_name, "version": installed}
            if component_namespace:
                component_attributes["namespace"] = component_namespace
            if component_ecosystem:
                component_attributes["ecosystem"] = component_ecosystem
            if isinstance(purl, str):
                component_attributes["purl"] = purl
            for predicate, value, field, typed_version in (
                ("component.name", component_name, "PkgName", False),
                ("component.version", installed, "InstalledVersion", True),
                ("package.installed_version", installed, "InstalledVersion", False),
            ):
                if predicate in requested:
                    records.append((predicate, _typed_string(value, version=typed_version), _json_pointer(*base, field), "component", component_attributes, (result_index, vulnerability_index, predicate)))
            if "component.purl" in requested and isinstance(purl, str) and purl:
                records.append(("component.purl", _typed_string(purl), _json_pointer(*base, "PkgIdentifier", "PURL"), "component", component_attributes, purl))
            if "component.location" in requested and isinstance(vulnerability.get("PkgPath"), str) and vulnerability["PkgPath"]:
                records.append(("component.location", _typed_string(vulnerability["PkgPath"]), _json_pointer(*base, "PkgPath"), "component", {**component_attributes, "location": vulnerability["PkgPath"]}, vulnerability["PkgPath"]))
            if "component.ecosystem" in requested and isinstance(component_ecosystem, str) and component_ecosystem:
                records.append(("component.ecosystem", _typed_string(component_ecosystem), _json_pointer("Results", result_index, "Type"), "component", component_attributes, component_ecosystem))
            if "component.namespace" in requested and isinstance(component_namespace, str) and component_namespace:
                records.append(("component.namespace", _typed_string(component_namespace), _json_pointer(*base, "PkgIdentifier", "PURL"), "component", component_attributes, component_namespace))
            vulnerability_id = vulnerability["VulnerabilityID"]
            for predicate in ("vulnerability.id", "scanner.finding"):
                if predicate in requested:
                    records.append((predicate, _typed_string(vulnerability_id), _json_pointer(*base, "VulnerabilityID"), "component", component_attributes, vulnerability_id))
            affected = vulnerability.get("AffectedRange") or vulnerability.get("VulnerableVersions")
            if "vulnerability.affected_range" in requested and isinstance(affected, str) and affected:
                field = "AffectedRange" if vulnerability.get("AffectedRange") else "VulnerableVersions"
                records.append(("vulnerability.affected_range", _typed_string(affected), _json_pointer(*base, field), "component", component_attributes, affected))
            fixed = vulnerability.get("FixedVersion")
            if "vulnerability.fixed_version" in requested and isinstance(fixed, str) and fixed:
                records.append(("vulnerability.fixed_version", _typed_string(fixed), _json_pointer(*base, "FixedVersion"), "component", component_attributes, fixed))
    records.sort(key=lambda item: (item[0], item[2], canonical_bytes(item[1])))
    result: list[dict[str, Any]] = []
    seen_identity_material: set[bytes] = set()
    for predicate, value, pointer, subject_kind, attributes, material in records:
        subject = _subject(subject_kind, attributes, material)
        locator = _locator(pointer, source_locators)
        identity_material = {"predicate": predicate, "subject": subject, "value": value, "locator": locator}
        dedupe_key = canonical_bytes({
            "predicate": predicate,
            "subject_kind": subject_kind,
            "subject_attributes": attributes,
            "value": value,
            "locator": locator,
        })
        if dedupe_key in seen_identity_material:
            continue
        seen_identity_material.add(dedupe_key)
        result.append({
            "observation_id": _deterministic_uuid({"task": work_package.task_id, "attempt": work_package.attempt_id, **identity_material}),
            "observation_key": deterministic_hash_key(identity_material, key_type="observation"),
            "predicate": predicate,
            "value": value,
            "status": "OBSERVED",
            "observed_at": provenance["observed_at"],
            "origin_attempt_id": work_package.attempt_id,
            "subject_proposal": subject,
            "provenance": {
                "source_identity_id": provenance["source_identity_id"],
                "acquisition_event_id": provenance["acquisition_event_id"],
                "snapshot_identity_id": provenance["snapshot_identity_id"],
                "content_identity_id": provenance["content_identity_id"],
                "locator": locator,
            },
            "evidence_references": list(provenance["evidence_reference_ids"]),
        })
    return result


def _failed_result(
    work_package: ProviderWorkPackage,
    code: str,
    message: str,
    occurred_at: Any,
    details: Mapping[str, Any],
) -> ProviderResult:
    if not isinstance(occurred_at, str) or not occurred_at:
        occurred_at = _DEFAULT_TIME
    error = {
        "error_id": _deterministic_uuid({"task": work_package.task_id, "attempt": work_package.attempt_id, "code": code, "message": message}),
        "code": code,
        "message": message,
        "severity": "error",
        "occurred_at": occurred_at,
    }
    if details:
        error["details"] = dict(details)
    snapshot_id = None
    provenance = work_package.inputs.get("provenance", work_package.inputs.get("source_provenance"))
    if isinstance(provenance, Mapping) and isinstance(provenance.get("snapshot_identity_id"), str):
        snapshot_id = provenance["snapshot_identity_id"]
    return ProviderResult(
        provider_result_id=_deterministic_uuid({
            "provider": PROVIDER_ID,
            "task": work_package.task_id,
            "attempt": work_package.attempt_id,
            "error_code": code,
            "error_message": message,
            "error_details": details,
        }),
        task_id=work_package.task_id,
        attempt_id=work_package.attempt_id,
        provider_name=PROVIDER_ID,
        provider_version=PROVIDER_VERSION,
        status="FAILED",
        output=ObservationBatch(()),
        raw_snapshot_ids=(snapshot_id,) if snapshot_id else (),
        errors=(error,),
        elapsed_seconds=0.0,
    )


def create_provider_spec() -> ProviderSpec:
    """Create the adapter specification without touching a global registry."""

    return ProviderSpec(
        provider_id=PROVIDER_ID,
        provider_version=PROVIDER_VERSION,
        provider_kind="scanner",
        provider=TrivyImportAdapter(),
        supported_predicates=SUPPORTED_PREDICATES,
        capabilities=("scanner.trivy_json_import",),
        allowed_operations=frozenset(),
        read_only=True,
        timeout_seconds=10,
    )


provider_spec = create_provider_spec
trivy_import_specification = create_provider_spec
TrivyImportProvider = TrivyImportAdapter


__all__ = [
    "PROVIDER_ID",
    "PROVIDER_VERSION",
    "SUPPORTED_PREDICATES",
    "TrivyImportAdapter",
    "TrivyImportProvider",
    "create_provider_spec",
    "provider_spec",
    "trivy_import_specification",
]
