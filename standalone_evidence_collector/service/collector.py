"""Generic, read-only collection entry point for the standalone collector.

The service is intentionally a thin orchestration boundary.  Provider-specific
input shaping remains in provider task definitions supplied by the caller or by
the injected planner; this module owns request/provenance construction,
storage, scheduling, and bundle assembly.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Mapping, Protocol, Sequence
from uuid import UUID, uuid4

from standalone_evidence_collector.bundle import EvidenceBundleAssembler
from standalone_evidence_collector.identity import (
    IdentityRegistry,
    UnknownIdentityError,
    deterministic_identity_key,
)
from standalone_evidence_collector.providers import ResourceLimits, StaticProviderRegistry
from standalone_evidence_collector.providers.adapters.advisory_lookup import ADVISORY_LOOKUP_SPEC
from standalone_evidence_collector.providers.adapters.artifact_inspection import ARTIFACT_INSPECTION_SPEC
from standalone_evidence_collector.providers.adapters.build_context import BUILD_CONTEXT_PROVIDER_SPEC
from standalone_evidence_collector.providers.adapters.candidate_availability import CANDIDATE_AVAILABILITY_SPEC
from standalone_evidence_collector.providers.adapters.component_identity import COMPONENT_IDENTITY_PROVIDER_SPEC
from standalone_evidence_collector.providers.adapters.dependency_graph import DEPENDENCY_GRAPH_SPEC
from standalone_evidence_collector.providers.adapters.image_binding import image_binding_specification
from standalone_evidence_collector.providers.adapters.maven_registry_metadata import MAVEN_REGISTRY_METADATA_SPEC
from standalone_evidence_collector.providers.adapters.package_context import PACKAGE_CONTEXT_SPEC
from standalone_evidence_collector.providers.adapters.runtime_observation import PROVIDER_SPEC as RUNTIME_OBSERVATION_SPEC
from standalone_evidence_collector.providers.adapters.trivy_import import trivy_import_specification
from standalone_evidence_collector.scheduler import Scheduler, SchedulerResult
from standalone_evidence_collector.service.acquisition_planner import AcquisitionPlan, AutomaticAcquisitionPlanner
from standalone_evidence_collector.service.acquisition_runtime import AcquisitionRuntimeResult, run_acquisition
from standalone_evidence_collector.serialization import canonical_bytes
from standalone_evidence_collector.storage import EvidenceStore
from standalone_evidence_collector.validation import deterministic_hash_key, validate_uuid_v4


CONTRACT_VERSION = "1.0.0"
PREDICATE_REGISTRY_ID = "urn:kalama:standalone-evidence-collector:predicates:initial-slice"
DEFAULT_SCANNER_RESULT_REF = "urn:kalama:standalone-evidence-collector:input:trivy-report"
DEFAULT_SOURCE_LOCATOR = {"kind": "provider_record", "value": "caller-supplied:trivy-report"}
DEFAULT_LIMITS = {
    "max_candidates": 1000,
    "max_candidate_expansions": 100,
    "max_network_requests": 0,
    "max_download_bytes": 0,
    "max_snapshot_bytes": 10 * 1024 * 1024,
    "max_collection_duration_seconds": 30,
    "max_parallelism": 1,
    "max_provider_timeout_seconds": 5,
    "max_retries_per_task": 0,
}


class CollectionServiceError(ValueError):
    """Invalid service input or an unfulfillable collection plan."""


@dataclass(frozen=True)
class CollectionPlanContext:
    """Inputs exposed to a planner without benchmark-specific assumptions."""

    request_id: str
    target_image: Mapping[str, Any]
    trivy_report: Any
    finding_selection: Any
    supporting_evidence: Mapping[str, Any]
    collection_policy: Mapping[str, Any]
    provenance: Mapping[str, Any]
    provider_registry: StaticProviderRegistry
    limits: ResourceLimits


class CollectionPlanner(Protocol):
    """Planner seam used by the service; implementations return scheduler definitions."""

    def plan(self, context: CollectionPlanContext) -> Sequence[Mapping[str, Any]]:
        ...


class PolicyCollectionPlanner:
    """Default planner for the frozen v1 boundary.

    A caller may provide provider task definitions in collection policy.  When
    none are supplied, the registered provider advertising the Trivy import
    capability is used for the supplied report.  No target identity is
    hardcoded and no provider is selected from benchmark names.
    """

    def plan(self, context: CollectionPlanContext) -> Sequence[Mapping[str, Any]]:
        policy = context.collection_policy
        explicit = policy.get("task_definitions", policy.get("provider_tasks", policy.get("tasks")))
        if explicit is not None:
            if not isinstance(explicit, list):
                raise CollectionServiceError("collection_policy task definitions must be a list")
            return tuple(deepcopy(item) for item in explicit)

        requested_provider = policy.get("trivy_provider_id")
        specification = None
        if requested_provider is not None:
            try:
                specification = context.provider_registry.get(requested_provider)
            except LookupError as exc:
                raise CollectionServiceError(f"configured Trivy provider is not registered: {requested_provider}") from exc
        else:
            matching = [
                item
                for item in context.provider_registry.specifications()
                if "scanner.trivy_json_import" in item.capabilities
            ]
            if len(matching) == 1:
                specification = matching[0]
            elif not matching:
                raise CollectionServiceError(
                    "no registered provider advertises scanner.trivy_json_import; "
                    "supply collection_policy.task_definitions or trivy_provider_id"
                )
            else:
                raise CollectionServiceError("multiple Trivy import providers are registered; select trivy_provider_id")

        requested = policy.get("requested_predicates", specification.supported_predicates)
        if not isinstance(requested, (list, tuple)) or not requested:
            raise CollectionServiceError("requested_predicates must be a non-empty sequence")
        task_id = policy.get("task_definition_id", _uuid())
        return ({
            "task_definition_id": task_id,
            "name": policy.get("task_name", specification.provider_id),
            "provider_id": specification.provider_id,
            "provider_version": specification.provider_version,
            "provider_kind": specification.provider_kind,
            "requested_predicates": list(requested),
            "prerequisites": list(policy.get("prerequisites", ())),
            "read_only": True,
            "timeout_seconds": policy.get("timeout_seconds", specification.timeout_seconds),
            "retry_policy": deepcopy(policy.get("retry_policy", {"max_attempts": 1})),
            "inputs": {},
        },)


@dataclass
class CollectionResult:
    """Result of one collection request plus its scheduler execution record."""

    bundle: Mapping[str, Any]
    scheduler_result: SchedulerResult
    request: Mapping[str, Any]
    identity_registry: IdentityRegistry
    evidence_store: EvidenceStore
    _owned_store: bool = False
    _temporary_directory: TemporaryDirectory[str] | None = None

    @property
    def collection_status(self) -> str:
        return str(self.bundle.get("collection_status", ""))

    @property
    def selected_finding_ids(self) -> tuple[str, ...]:
        selectors = self.bundle.get("request", {}).get("scope", {}).get("vulnerability_selectors", ())
        return tuple(selectors) if isinstance(selectors, list) else ()

    def close(self) -> None:
        if self._owned_store:
            self.evidence_store.close()
            if self._temporary_directory is not None:
                self._temporary_directory.cleanup()
                self._temporary_directory = None

    def __enter__(self) -> "CollectionResult":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _uuid(value: str | None = None) -> str:
    result = value or str(uuid4())
    validate_uuid_v4(result, field="internal_id")
    return result


def _timestamp(value: str | None = None) -> str:
    if value is not None:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise CollectionServiceError("requested_at must be an ISO-8601 timestamp") from exc
        if parsed.tzinfo is None:
            raise CollectionServiceError("requested_at must include a timezone")
        return value
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _limits(value: ResourceLimits | Mapping[str, Any] | None) -> ResourceLimits:
    if isinstance(value, ResourceLimits):
        return value
    if value is not None and not isinstance(value, Mapping):
        raise TypeError("resource_limits must be ResourceLimits or a mapping")
    raw = dict(DEFAULT_LIMITS)
    raw.update(dict(value or {}))
    raw.pop("max_tasks", None)
    raw.pop("used_tasks", None)
    raw.pop("exhausted_limits", None)
    raw.pop("total_deadline_seconds", None)
    return ResourceLimits.from_mapping(raw)


def _report_bytes(report: Mapping[str, Any] | str | bytes) -> bytes:
    if isinstance(report, Mapping):
        return canonical_bytes(report)
    if isinstance(report, str):
        return report.encode("utf-8")
    if isinstance(report, bytes):
        return bytes(report)
    raise TypeError("trivy_report must be a mapping, JSON text, or bytes")


def _report_mapping(report: Mapping[str, Any] | str | bytes) -> dict[str, Any]:
    if isinstance(report, Mapping):
        return deepcopy(dict(report))
    try:
        value = json.loads(report.decode("utf-8") if isinstance(report, bytes) else report)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CollectionServiceError(f"finding selection requires a valid JSON Trivy report: {exc}") from exc
    if not isinstance(value, dict):
        raise CollectionServiceError("Trivy report must be a JSON object")
    return value


def _selection_ids(selection: Any) -> tuple[str, ...] | None:
    if selection is None:
        return None
    if isinstance(selection, str):
        values = (selection,)
    elif isinstance(selection, Mapping):
        raw = selection.get("vulnerability_ids", selection.get("cves", selection.get("cve")))
        if isinstance(raw, str):
            values = (raw,)
        elif isinstance(raw, (list, tuple)):
            values = tuple(raw)
        else:
            raise CollectionServiceError("finding_selection must contain vulnerability_ids, cves, or cve")
    elif isinstance(selection, (list, tuple)):
        values = tuple(selection)
    else:
        raise TypeError("finding_selection must be a CVE string, sequence, mapping, or None")
    if not values or any(not isinstance(item, str) or not item for item in values):
        raise CollectionServiceError("finding_selection must contain non-empty strings")
    if len(values) != len(set(values)):
        raise CollectionServiceError("finding_selection must not contain duplicates")
    return values


def _target_selector(selection: Any) -> Mapping[str, str] | None:
    if not isinstance(selection, Mapping) or "component_name" not in selection:
        return None
    ids = _selection_ids(selection)
    if ids is None or len(ids) != 1:
        raise CollectionServiceError("target selection requires exactly one CVE")
    target = {"component_name": selection["component_name"]}
    if not isinstance(target["component_name"], str) or not target["component_name"]:
        raise CollectionServiceError("target component_name must be a non-empty string")
    for field in ("installed_version", "purl"):
        if field in selection:
            if not isinstance(selection[field], str) or not selection[field]:
                raise CollectionServiceError(f"target {field} must be a non-empty string")
            target[field] = selection[field]
    return target


def _select_report(report: Mapping[str, Any] | str | bytes, selection: Any) -> Mapping[str, Any] | str | bytes:
    selected = _selection_ids(selection)
    if selected is None:
        return deepcopy(report) if isinstance(report, Mapping) else report
    value = _report_mapping(report)
    wanted = set(selected)
    target = _target_selector(selection)
    matches = 0
    results = value.get("Results")
    if isinstance(results, list):
        filtered: list[Any] = []
        for result in results:
            if not isinstance(result, Mapping):
                filtered.append(deepcopy(result))
                continue
            copied = deepcopy(dict(result))
            vulnerabilities = copied.get("Vulnerabilities")
            if isinstance(vulnerabilities, list):
                kept = []
                for item in vulnerabilities:
                    if not isinstance(item, Mapping) or item.get("VulnerabilityID") not in wanted:
                        continue
                    if target is not None:
                        if item.get("PkgName") != target["component_name"]:
                            continue
                        if "installed_version" in target and item.get("InstalledVersion") != target["installed_version"]:
                            continue
                        purl = item.get("PkgIdentifier", {}).get("PURL") if isinstance(item.get("PkgIdentifier"), Mapping) else None
                        if "purl" in target and purl != target["purl"]:
                            continue
                        matches += 1
                    kept.append(deepcopy(item))
                copied["Vulnerabilities"] = kept
            filtered.append(copied)
        value["Results"] = filtered
    if target is not None and matches != 1:
        reason = "not found" if matches == 0 else "ambiguous"
        raise CollectionServiceError(f"target CVE/package selection is {reason}: {selected[0]} / {target['component_name']} ({matches} matches)")
    return value


def _locator(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise CollectionServiceError(f"{field} must be a locator mapping")
    result = dict(value)
    if result.get("kind") not in {
        "uri", "file_path", "json_pointer", "json_path", "line_range", "byte_range",
        "command_output_range", "provider_record",
    }:
        raise CollectionServiceError(f"{field}.kind is unsupported")
    if not isinstance(result.get("value"), str) or not result["value"]:
        raise CollectionServiceError(f"{field}.value must be a non-empty string")
    if result["kind"] in {"line_range", "byte_range", "command_output_range"} and not all(
        isinstance(result.get(name), int) and result[name] >= 0 for name in ("start", "end")
    ):
        raise CollectionServiceError(f"{field} requires non-negative start and end")
    return result


def _digest_record(data: bytes) -> dict[str, Any]:
    return {"algorithm": "sha256", "encoding": "hex", "value": hashlib.sha256(data).hexdigest()}


def _reproducibility_metadata(
    *,
    policy: Mapping[str, Any],
    target_image: Mapping[str, Any],
    finding_selection: Any,
    resource_limits: ResourceLimits,
    report_bytes: bytes,
) -> dict[str, Any]:
    """Record replay inputs without adding fields to the frozen bundle schema."""

    invocation = {
        "target_image": deepcopy(dict(target_image)),
        "finding_selection": deepcopy(finding_selection),
        "collection_policy": deepcopy(dict(policy)),
        "resource_limits": {
            name: getattr(resource_limits, name)
            for name in ResourceLimits.__dataclass_fields__
            if name.startswith("max_")
        },
    }
    return {
        "source_revision": policy.get("source_revision", "UNSPECIFIED"),
        "invocation_parameters": invocation,
        "input_hashes": {
            "trivy_report": _digest_record(report_bytes),
            "invocation_parameters": _digest_record(canonical_bytes(invocation)),
        },
    }


def _issue_uuid(kind: str, value: Mapping[str, Any]) -> str:
    raw = bytearray(hashlib.sha256(canonical_bytes({"kind": kind, "value": dict(value)})).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(raw)))


def _json_safe(value: Any) -> Any:
    """Keep binary acquisition payloads out of unrelated provider inputs."""

    if isinstance(value, bytes):
        return {
            "sha256": hashlib.sha256(value).hexdigest(),
            "byte_length": len(value),
            "content_omitted": True,
        }
    if isinstance(value, Mapping):
        return {str(key): _json_safe(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(child) for child in value]
    return value


def _typed_errors(values: Sequence[Mapping[str, Any]]) -> tuple[dict[str, Any], ...]:
    allowed = {
        "INVALID_REQUEST", "UNSUPPORTED_TASK", "PREREQUISITE_UNSATISFIED", "SOURCE_UNAVAILABLE",
        "ACQUISITION_FAILED", "TIMEOUT", "PARSE_FAILED", "SCHEMA_FAILED", "CONTENT_MISMATCH",
        "IDENTITY_MISMATCH", "POLICY_BLOCKED", "PROVIDER_FAILED", "INTERNAL_ERROR",
    }
    mapped = {"LIMIT_EXCEEDED": "POLICY_BLOCKED", "ALLOWLIST_REJECTED": "POLICY_BLOCKED", "NETWORK_DISABLED": "SOURCE_UNAVAILABLE", "REDIRECT_BLOCKED": "POLICY_BLOCKED"}
    result: list[dict[str, Any]] = []
    for raw in values:
        if not isinstance(raw, Mapping):
            continue
        item = dict(raw)
        code = mapped.get(str(item.get("code", "ACQUISITION_FAILED")), str(item.get("code", "ACQUISITION_FAILED")))
        if code not in allowed:
            code = "ACQUISITION_FAILED"
        item = {
            "error_id": item.get("error_id") or _issue_uuid("error", {"code": code, "message": str(item.get("message", "acquisition failed")), "details": item.get("details", {})}),
            "code": code,
            "message": str(item.get("message", "acquisition failed")) or "acquisition failed",
            "severity": item.get("severity", "error") if item.get("severity") in {"error", "fatal"} else "error",
            "occurred_at": item.get("occurred_at", "1970-01-01T00:00:00Z"),
        }
        for name in ("task_id", "provider_name", "retryable", "details"):
            if name in raw and (name != "details" or isinstance(raw[name], Mapping)):
                item[name] = deepcopy(raw[name])
        result.append(item)
    return tuple(result)


def _typed_warnings(values: Sequence[Mapping[str, Any]]) -> tuple[dict[str, Any], ...]:
    allowed = {"STALE_SOURCE", "PARTIAL_RESULT", "UNTRUSTED_SOURCE", "CONFLICTING_EVIDENCE", "UNKNOWN_VALUE", "NOT_APPLICABLE", "LOSSY_NORMALIZATION", "REDACTED_CONTENT"}
    mapped = {"SOURCE_UNAVAILABLE": "UNKNOWN_VALUE", "TRUNCATED": "PARTIAL_RESULT", "LIMIT_EXCEEDED": "PARTIAL_RESULT"}
    result: list[dict[str, Any]] = []
    for raw in values:
        if not isinstance(raw, Mapping):
            continue
        code = mapped.get(str(raw.get("code", "UNKNOWN_VALUE")), str(raw.get("code", "UNKNOWN_VALUE")))
        if code not in allowed:
            code = "UNKNOWN_VALUE"
        item = {
            "warning_id": raw.get("warning_id") or _issue_uuid("warning", {"code": code, "message": str(raw.get("message", "unknown evidence")), "source": raw.get("source_locator")}),
            "code": code,
            "message": str(raw.get("message", "unknown evidence")) or "unknown evidence",
            "occurred_at": raw.get("occurred_at", "1970-01-01T00:00:00Z"),
        }
        for name in ("task_id", "evidence_reference_ids"):
            if name in raw:
                item[name] = deepcopy(raw[name])
        result.append(item)
    return tuple(result)


def _gap_warning(gap: Mapping[str, Any], occurred_at: str) -> dict[str, Any]:
    provider = str(gap.get("provider_id", gap.get("provider", "acquisition")))
    predicate = str(gap.get("predicate", "evidence"))
    reason = str(gap.get("reason", "evidence source is unavailable"))
    return {"code": "UNKNOWN_VALUE", "message": f"{provider}: {predicate}: {reason}", "occurred_at": occurred_at}


def _automatic_acquisition_requested(policy: Mapping[str, Any], support: Mapping[str, Any]) -> bool:
    if any(policy.get(key) is not None for key in ("task_definitions", "provider_tasks", "tasks")):
        return False
    if policy.get("automatic_acquisition") is True or policy.get("auto_plan") is True:
        return True
    acquisition = policy.get("acquisition", policy.get("acquisition_policy"))
    if isinstance(acquisition, Mapping) and acquisition.get("enabled") is not False:
        return any(key not in {"enabled", "read_only"} for key in acquisition)
    return any(key in support for key in {"component_records", "package_records", "metadata_records", "dependency_records", "artifact_records", "advisories", "image_observations"})


def _target(target_image: Mapping[str, Any], registry: IdentityRegistry) -> dict[str, Any]:
    if not isinstance(target_image, Mapping) or not target_image:
        raise TypeError("target_image must be a non-empty mapping")
    subject_kind = target_image.get("identity_kind", "target")
    if subject_kind not in {"target", "image"}:
        raise CollectionServiceError("target_image.identity_kind must be target or image")
    subject_id = target_image.get("identity_id", target_image.get("target_id"))
    identity = {
        key: deepcopy(value)
        for key, value in target_image.items()
        if key not in {"identity_kind", "identity_id", "target_id"}
    }
    if not identity:
        raise CollectionServiceError("target_image must contain identity material")
    if subject_id is None:
        return registry.register_subject(subject_kind, identity, display_name=identity.get("reference"))
    validate_uuid_v4(subject_id, field="target_image.identity_id")
    try:
        existing = registry.subject(subject_id)
    except UnknownIdentityError:
        return registry.register_subject(subject_kind, identity, subject_id=subject_id, display_name=identity.get("reference"))
    expected_key = deterministic_identity_key({"kind": subject_kind, **identity}, key_type="candidate")
    if existing.get("subject_kind") != subject_kind or existing.get("identity_key") != expected_key:
        raise CollectionServiceError("target image identity conflicts with an existing subject")
    return existing


def _default_registry() -> StaticProviderRegistry:
    # All adapters are statically packaged. The default planner still selects
    # only the Trivy import task; explicit policy task definitions may select
    # another already-implemented adapter without dynamic plugin loading.
    return StaticProviderRegistry((
        ADVISORY_LOOKUP_SPEC,
        ARTIFACT_INSPECTION_SPEC,
        BUILD_CONTEXT_PROVIDER_SPEC,
        CANDIDATE_AVAILABILITY_SPEC,
        COMPONENT_IDENTITY_PROVIDER_SPEC,
        DEPENDENCY_GRAPH_SPEC,
        image_binding_specification(),
        MAVEN_REGISTRY_METADATA_SPEC,
        PACKAGE_CONTEXT_SPEC,
        RUNTIME_OBSERVATION_SPEC,
        trivy_import_specification(),
    ))


def _task_definitions(
    planned: Sequence[Mapping[str, Any]],
    *,
    common_inputs: Mapping[str, Any],
    registry: StaticProviderRegistry,
    fallback_predicates: Sequence[str],
) -> list[dict[str, Any]]:
    definitions: list[dict[str, Any]] = []
    for item in planned:
        if not isinstance(item, Mapping):
            raise CollectionServiceError("planner task definitions must be mappings")
        task = deepcopy(dict(item))
        task["task_definition_id"] = task.get("task_definition_id", _uuid())
        validate_uuid_v4(task["task_definition_id"], field="task_definition_id")
        provider_id = task.get("provider_id")
        if not isinstance(provider_id, str) or not provider_id:
            raise CollectionServiceError("task definition provider_id is required")
        try:
            specification = registry.get(provider_id)
        except LookupError:
            specification = None
        task["name"] = task.get("name", provider_id)
        task["provider_version"] = task.get("provider_version", specification.provider_version if specification else "1.0.0")
        task["provider_kind"] = task.get("provider_kind", specification.provider_kind if specification else "manual")
        predicates = task.get("requested_predicates", fallback_predicates)
        if not isinstance(predicates, (list, tuple)) or not predicates:
            raise CollectionServiceError(f"task {provider_id} requires requested_predicates")
        task["requested_predicates"] = list(dict.fromkeys(predicates))
        task["prerequisites"] = list(task.get("prerequisites", ()))
        if task.get("read_only") is not True:
            raise CollectionServiceError(f"task {provider_id} must be read-only")
        task_inputs = deepcopy(dict(task.get("inputs", {})))
        # Strict adapters such as build-context accept only their typed work
        # package records.  The generic scanner envelope is not provider
        # input and must not be merged into that bounded schema.
        task["inputs"] = task_inputs if provider_id == "build-context" else {
            **deepcopy(dict(common_inputs)),
            **task_inputs,
        }
        definitions.append(task)
    if not definitions:
        raise CollectionServiceError("collection planner returned no task definitions")
    return definitions


def _public_request(request: Mapping[str, Any], definitions: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    value = deepcopy(dict(request))
    public_definitions: list[dict[str, Any]] = []
    for definition in definitions:
        item = {key: deepcopy(child) for key, child in definition.items() if key != "inputs"}
        public_definitions.append(item)
    value["task_definitions"] = public_definitions
    return value


class EvidenceCollectorService:
    """Collect a caller-supplied Trivy report into a validated EvidenceBundle."""

    def __init__(
        self,
        *,
        provider_registry: StaticProviderRegistry | None = None,
        planner: CollectionPlanner | None = None,
        identity_registry: IdentityRegistry | None = None,
        evidence_store: EvidenceStore | None = None,
        database_path: str | Path | None = None,
        content_root: str | Path | None = None,
    ) -> None:
        if evidence_store is not None and database_path is not None:
            raise ValueError("supply evidence_store or database_path, not both")
        self.provider_registry = provider_registry or _default_registry()
        self.planner = planner or PolicyCollectionPlanner()
        self._planner_was_injected = planner is not None
        self.identity_registry = identity_registry or IdentityRegistry()
        self._temporary_directory: TemporaryDirectory[str] | None = None
        self._owned_store = evidence_store is None
        if evidence_store is not None:
            self.evidence_store = evidence_store
        elif database_path is not None:
            self.evidence_store = EvidenceStore(database_path, content_root)
        else:
            self._temporary_directory = TemporaryDirectory(prefix="standalone-evidence-collector-")
            path = Path(self._temporary_directory.name) / "evidence.sqlite3"
            self.evidence_store = EvidenceStore(path, content_root)

    def collect(
        self,
        *,
        target_image: Mapping[str, Any] | None = None,
        target_image_identity: Mapping[str, Any] | None = None,
        trivy_report: Mapping[str, Any] | str | bytes,
        finding_selection: Any = None,
        supporting_evidence: Mapping[str, Any] | None = None,
        collection_policy: Mapping[str, Any] | None = None,
        resource_limits: ResourceLimits | Mapping[str, Any] | None = None,
    ) -> CollectionResult:
        if target_image is None:
            target_image = target_image_identity
        elif target_image_identity is not None:
            raise CollectionServiceError("supply target_image or target_image_identity, not both")
        if target_image is None:
            raise CollectionServiceError("target_image is required")
        policy = dict(collection_policy or {})
        support = dict(supporting_evidence or {})
        if not isinstance(supporting_evidence, (Mapping, type(None))):
            raise TypeError("supporting_evidence must be a mapping or None")
        if policy.get("read_only", True) is not True:
            raise CollectionServiceError("collection policy must be read-only")
        # Parse early so malformed caller input is rejected before identities,
        # storage, or provider dispatch are touched.
        if isinstance(trivy_report, (str, bytes)):
            _report_mapping(trivy_report)
        limits = _limits(resource_limits)
        request_id = _uuid(policy.get("request_id"))
        requested_at = _timestamp(policy.get("requested_at", policy.get("observed_at")))
        target = _target(target_image, self.identity_registry)
        raw_report = _report_mapping(trivy_report)
        selected_report = _select_report(trivy_report, finding_selection)
        # The public API accepts JSON text/bytes as well as mappings. Providers
        # receive the typed report object, never an unparsed transport value.
        if not isinstance(selected_report, Mapping):
            selected_report = _report_mapping(selected_report)
        # Keep the supplied scanner bytes as the Evidence Content.  Selection
        # is a provider scope, not a rewrite of the raw Trivy artifact.
        report_bytes = _report_bytes(trivy_report)
        digest = _digest_record(report_bytes)
        source_locator = _locator(policy.get("source_locator", DEFAULT_SOURCE_LOCATOR), "source_locator")
        source_id = _uuid(policy.get("source_identity_id"))
        acquisition_id = _uuid(policy.get("acquisition_event_id"))
        content_id = _uuid(policy.get("content_identity_id"))
        snapshot_id = _uuid(policy.get("snapshot_identity_id"))
        evidence_id = _uuid(policy.get("evidence_reference_id"))

        source = {
            "source_identity_id": source_id,
            "source_key": deterministic_hash_key({"authority": policy.get("source_authority", "trivy-import"), "locator": source_locator}, key_type="source"),
            "source_type": policy.get("source_type", "scanner"),
            "authority": policy.get("source_authority", "trivy-import"),
            "locator": source_locator,
            "trust": policy.get("source_trust", "unknown"),
            "provider_name": "trivy-import",
            "provider_version": "0.1.0",
        }
        acquisition = {
            "acquisition_event_id": acquisition_id,
            "request_id": request_id,
            "source_identity_id": source_id,
            "method": "read",
            "started_at": requested_at,
            "completed_at": requested_at,
            "status": "succeeded",
            "attempt": 1,
            "request_fingerprint": deterministic_hash_key({"request_id": request_id, "content": digest}, key_type="request"),
            "transport": policy.get("transport", "manual"),
            "notes": "caller-supplied Trivy report; no Docker or network acquisition performed",
        }
        content = {
            "content_identity_id": content_id,
            "content_key": deterministic_hash_key({"sha256": digest["value"]}, key_type="content"),
            "digest": digest,
            "byte_length": len(report_bytes),
            "media_type": "application/json",
            "representation": "raw",
        }
        snapshot = {
            "snapshot_identity_id": snapshot_id,
            "snapshot_key": deterministic_hash_key({"acquisition": acquisition_id, "content": digest["value"]}, key_type="snapshot"),
            "acquisition_event_id": acquisition_id,
            "content_identity_id": content_id,
            "captured_at": requested_at,
            "snapshot_type": "raw",
        }
        evidence = {
            "evidence_reference_id": evidence_id,
            "source_identity_id": source_id,
            "acquisition_event_id": acquisition_id,
            "snapshot_identity_id": snapshot_id,
            "content_identity_id": content_id,
            "locator": _locator(policy.get("evidence_locator", source_locator), "evidence_locator"),
        }
        self.evidence_store.put_source(source)
        self.evidence_store.put_acquisition(acquisition)
        self.evidence_store.put_content(content, report_bytes)
        self.evidence_store.put_snapshot(snapshot)
        self.evidence_store.put_evidence_reference(evidence)

        provenance = {
            "source_identity_id": source_id,
            "acquisition_event_id": acquisition_id,
            "snapshot_identity_id": snapshot_id,
            "content_identity_id": content_id,
            "locator": deepcopy(source_locator),
            "observed_at": requested_at,
            "evidence_reference_ids": [evidence_id],
        }
        source_locators = policy.get("source_locators", support.get("source_locators", {}))
        if not isinstance(source_locators, Mapping):
            raise CollectionServiceError("source_locators must be a mapping")
        provider_provenance = {
            key: provenance[key]
            for key in (
                "source_identity_id",
                "acquisition_event_id",
                "snapshot_identity_id",
                "content_identity_id",
                "locator",
            )
        }
        initial_auto_requested = _automatic_acquisition_requested(policy, support)
        acquisition_configured = "acquisition" in policy or "acquisition_policy" in policy
        if initial_auto_requested or acquisition_configured:
            acquisition_runtime = run_acquisition(
                request_id=request_id,
                target_image=target_image,
                trivy_report=selected_report,
                finding_selection=finding_selection,
                supporting_evidence=support,
                collection_policy=policy,
                resource_limits=limits,
                identity_registry=self.identity_registry,
                base_provenance=provenance,
                base_evidence_reference_id=evidence_id,
            )
        else:
            acquisition_runtime = AcquisitionRuntimeResult(support)
        support = dict(acquisition_runtime.supporting_evidence)
        planning_target = deepcopy(dict(target_image))
        planning_target.setdefault("identity_id", target["subject_id"])
        common_inputs = {
            "document": raw_report,
            "trivy_report": raw_report,
            "target_image": planning_target,
            "finding_selection": deepcopy(finding_selection),
            "supporting_evidence": _json_safe(support),
            "provenance": provider_provenance,
            "observed_at": requested_at,
            "evidence_reference_ids": [evidence_id],
            "source_locators": deepcopy(dict(source_locators)),
            "input_transport": policy.get("input_transport", "manual"),
        }
        plan_context = CollectionPlanContext(
            request_id=request_id,
            target_image=planning_target,
            trivy_report=raw_report,
            finding_selection=deepcopy(finding_selection),
            supporting_evidence=deepcopy(support),
            collection_policy=deepcopy(policy),
            provenance=deepcopy(provenance),
            provider_registry=self.provider_registry,
            limits=limits,
        )
        auto_requested = _automatic_acquisition_requested(policy, support)
        planner = self.planner
        if not self._planner_was_injected and auto_requested:
            planner = AutomaticAcquisitionPlanner(self.provider_registry)
        planned = planner.plan(plan_context)
        planner_gaps = tuple(getattr(planned, "gaps", ()))
        fallback_predicates = tuple(policy.get("requested_predicates", ()))
        if not fallback_predicates:
            fallback_predicates = tuple(self.provider_registry.specifications()[0].supported_predicates)
        definitions = _task_definitions(
            planned,
            common_inputs=common_inputs,
            registry=self.provider_registry,
            fallback_predicates=fallback_predicates,
        )
        requested_predicates = sorted({predicate for item in definitions for predicate in item["requested_predicates"]})
        raw_limits = dict(policy.get("limits", {})) if isinstance(policy.get("limits"), Mapping) else {}
        raw_limits.update({
            name: getattr(limits, name)
            for name in ResourceLimits.__dataclass_fields__
            if name.startswith("max_") or name.startswith("used_")
        })
        raw_limits["max_tasks"] = int(raw_limits.get("max_tasks", len(definitions)))
        identity_records = self.identity_registry.records()
        has_candidate_identities = bool(identity_records["candidates"] or identity_records["resources"])
        requested_contract = policy.get("contract_version")
        if has_candidate_identities and requested_contract == "1.0.0":
            raise CollectionServiceError("candidate/resource evidence requires Evidence Contract 2.0.0")
        request = {
            "request_id": request_id,
            "contract_version": requested_contract if requested_contract is not None else ("2.0.0" if has_candidate_identities else CONTRACT_VERSION),
            "requested_at": requested_at,
            "target": {"identity_kind": target["subject_kind"], "identity_id": target["subject_id"]},
            "target_reference": {
                "requested_reference": target_image.get("reference", target_image.get("requested_reference")),
                "expected_image_identity": target_image.get("registry_manifest_digest", target_image.get("digest", target_image.get("trivy_artifact_id"))),
            },
            "scanner": {
                "result_ref": policy.get("scanner_result_ref", DEFAULT_SCANNER_RESULT_REF),
                "scanner_id": policy.get("scanner_id", "trivy"),
                "scanner_version": policy.get("scanner_version"),
                "database_identity": policy.get("database_identity"),
            },
            "scope": {
                "mode": "SELECTED" if finding_selection is not None else policy.get("scope_mode", "ALL"),
                "vulnerability_selectors": list(_selection_ids(finding_selection) or ()),
                "finding_selectors": [],
                "component_instance_selectors": [],
            },
            "requested_predicates": requested_predicates,
            "predicate_registry_id": PREDICATE_REGISTRY_ID,
            "task_definitions": definitions,
            "constraints": list(policy.get("constraints", ())),
            "limits": raw_limits,
            "read_only": True,
            "policy_version": policy.get("policy_version", "1.0.0"),
        }
        scheduler_result = Scheduler(
            self.provider_registry,
            self.identity_registry,
            self.evidence_store,
        ).run(request)
        public_request = _public_request(scheduler_result.bundle.get("request", request), definitions)
        reproducibility = _reproducibility_metadata(
            policy=policy,
            target_image=target_image,
            finding_selection=finding_selection,
            resource_limits=limits,
            report_bytes=_report_bytes(trivy_report),
        )
        provider_results = []
        for provider_result in scheduler_result.provider_results:
            item = deepcopy(dict(provider_result))
            metadata = item.get("collection_metadata")
            metadata = deepcopy(dict(metadata)) if isinstance(metadata, Mapping) else {}
            metadata["reproducibility"] = deepcopy(reproducibility)
            metadata["provider_execution"] = {
                "provider_result_id": item.get("provider_result_id"),
                "provider_name": item.get("provider_name"),
                "provider_version": item.get("provider_version"),
                "task_id": item.get("task_id"),
                "attempt_id": item.get("attempt_id"),
                "status": item.get("status"),
            }
            item["collection_metadata"] = metadata
            provider_results.append(item)
        runtime_errors = _typed_errors(acquisition_runtime.errors + tuple(support.get("errors", ())))
        runtime_warnings = _typed_warnings(
            acquisition_runtime.warnings
            + tuple(support.get("warnings", ()))
            + tuple(_gap_warning(item, requested_at) for item in acquisition_runtime.gaps)
            + tuple(_gap_warning(item, requested_at) for item in planner_gaps)
        )
        bundle = EvidenceBundleAssembler().assemble(
            request=public_request,
            provider_results=provider_results,
            identities=self.identity_registry.records(),
            tasks=scheduler_result.tasks,
            attempts=scheduler_result.attempts,
            sources=tuple(self.evidence_store.list_sources()) + acquisition_runtime.sources,
            acquisitions=tuple(self.evidence_store.list_acquisitions()) + acquisition_runtime.acquisitions,
            contents=tuple(self.evidence_store.list_contents()) + acquisition_runtime.contents,
            snapshots=tuple(self.evidence_store.list_snapshots()) + acquisition_runtime.snapshots,
            evidence_references=tuple(self.evidence_store.list_evidence_references()) + acquisition_runtime.evidence_references,
            errors=tuple(scheduler_result.errors) + runtime_errors,
            warnings=tuple(scheduler_result.warnings) + runtime_warnings,
            created_at=requested_at,
        )
        return CollectionResult(
            bundle=bundle,
            scheduler_result=scheduler_result,
            request=public_request,
            identity_registry=self.identity_registry,
            evidence_store=self.evidence_store,
            _owned_store=self._owned_store,
            _temporary_directory=self._temporary_directory,
        )

    collect_evidence = collect


EvidenceCollector = EvidenceCollectorService
CollectionService = EvidenceCollectorService
CollectionError = CollectionServiceError


def collect_evidence(**kwargs: Any) -> CollectionResult:
    """One-shot wrapper for callers that do not need service reuse."""

    return EvidenceCollectorService().collect(**kwargs)


__all__ = [
    "CollectionPlanContext",
    "CollectionPlanner",
    "CollectionResult",
    "CollectionService",
    "CollectionServiceError",
    "CollectionError",
    "EvidenceCollector",
    "EvidenceCollectorService",
    "PolicyCollectionPlanner",
    "collect_evidence",
]
