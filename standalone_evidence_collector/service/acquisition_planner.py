"""Deterministic planning for automatically selected evidence tasks.

This module only shapes bounded scheduler definitions.  It does not acquire
data, choose a remediation strategy, or invent provider input records.
Caller-supplied task definitions remain an explicit escape hatch.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import hashlib
import json
from collections.abc import Iterator, Mapping, Sequence
from typing import Any
from uuid import UUID

from standalone_evidence_collector.providers import ResourceLimits, StaticProviderRegistry
from standalone_evidence_collector.serialization import canonical_bytes


TRIVY_CAPABILITY = "scanner.trivy_json_import"
_EXPLICIT_TASK_KEYS = ("task_definitions", "provider_tasks", "tasks")
_MAVEN_TYPES = frozenset({"jar", "maven", "java", "gradle"})
_OS_CLASSES = frozenset({"os-pkgs", "os-pkg", "os_packages"})
_OS_TYPES = frozenset({"alpine", "apk", "debian", "ubuntu", "redhat", "rhel", "centos", "rocky", "fedora", "amazon", "rpm", "dpkg"})


class AcquisitionPlanningError(ValueError):
    """The planner input cannot be safely converted into task definitions."""


def _uuid(value: Any) -> str:
    raw = bytearray(hashlib.sha256(canonical_bytes(_canonical_seed(value))).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(raw)))


def _canonical_seed(value: Any) -> Any:
    """Keep binary acquisition payloads out of deterministic task IDs."""

    if isinstance(value, bytes):
        return {"__bytes_sha256__": hashlib.sha256(value).hexdigest(), "length": len(value)}
    if isinstance(value, Mapping):
        return {str(key): _canonical_seed(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canonical_seed(child) for child in value]
    return value


def _as_mapping(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise AcquisitionPlanningError(f"{field} must be a mapping")
    return value


def _bounded_records(value: Any) -> tuple[Mapping[str, Any], ...]:
    """Accept only bounded containers; never consume an arbitrary iterable."""

    if isinstance(value, Mapping):
        return (value,)
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(item for item in value if isinstance(item, Mapping))


def _report_mapping(value: Any) -> Mapping[str, Any] | None:
    if isinstance(value, Mapping):
        return value
    if isinstance(value, (str, bytes, bytearray)):
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return None
        return parsed if isinstance(parsed, Mapping) else None
    return None


def _report_profile(report: Any, *, max_records: int) -> tuple[bool, bool, bool]:
    """Return (has_os, has_maven, has_vulnerability) without unbounded scans."""

    value = _report_mapping(report)
    if value is None:
        return False, False, False
    results = value.get("Results", value.get("results", ()))
    if not isinstance(results, (list, tuple)):
        return False, False, False
    has_os = has_maven = has_vulnerability = False
    for result in results[:max_records]:
        if not isinstance(result, Mapping):
            continue
        class_name = str(result.get("Class", result.get("class", ""))).casefold()
        type_name = str(result.get("Type", result.get("type", ""))).casefold()
        if class_name in _OS_CLASSES or type_name in _OS_TYPES:
            has_os = True
        if class_name in {"lang-pkgs", "lang-pkg", "language-packages"} or type_name in _MAVEN_TYPES:
            has_maven = True
        vulnerabilities = result.get("Vulnerabilities", result.get("vulnerabilities", ()))
        if isinstance(vulnerabilities, (list, tuple)) and any(isinstance(item, Mapping) for item in vulnerabilities[:max_records]):
            has_vulnerability = True
        for finding in vulnerabilities[:max_records] if isinstance(vulnerabilities, (list, tuple)) else ():
            if not isinstance(finding, Mapping):
                continue
            purl = str((finding.get("PkgIdentifier") or finding.get("pkg_identifier") or {}).get("PURL", ""))
            package = str(finding.get("PkgName", finding.get("pkg_name", "")))
            if purl.casefold().startswith("pkg:maven/") or (":" in package and type_name in _MAVEN_TYPES):
                has_maven = True
    return has_os, has_maven, has_vulnerability


def _provider_inputs(support: Mapping[str, Any], provider_id: str, aliases: tuple[str, ...]) -> dict[str, Any]:
    """Find provider-compatible records in direct or acquisition result maps."""

    containers: list[Mapping[str, Any]] = [support]
    if provider_id == "build-context":
        build_context = support.get("build_context")
        if isinstance(build_context, Mapping):
            containers.append(build_context)
        dependency_records = support.get("dependency_records")
        if isinstance(dependency_records, Mapping):
            declarations = dependency_records.get("declarations")
            if isinstance(declarations, (list, tuple)):
                normalized: list[dict[str, Any]] = []
                for declaration in declarations:
                    if not isinstance(declaration, Mapping):
                        continue
                    source = declaration.get("declaration_source")
                    source = source if isinstance(source, Mapping) else {}
                    location = declaration.get("location", source.get("path"))
                    record = {
                        key: deepcopy(declaration[key])
                        for key in ("provenance", "evidence_reference_ids", "evidence_references", "observed_at", "ecosystem", "name", "version")
                        if key in declaration
                    }
                    if "ecosystem" not in record and source.get("kind") == "maven-pom":
                        record["ecosystem"] = "maven"
                    if "name" not in record or not isinstance(location, str):
                        continue
                    record["location"] = location
                    normalized.append(record)
                if normalized:
                    containers.append({"dependency_declaration_records": normalized})
    for name in ("provider_inputs", "acquisition_records", "acquisitions", "sources"):
        value = support.get(name)
        if isinstance(value, Mapping):
            candidate = value.get(provider_id)
            if isinstance(candidate, Mapping):
                containers.append(candidate)
            containers.append(value)

    if provider_id == "build-context":
        aggregated: dict[str, list[Mapping[str, Any]]] = {}
        canonical_aliases = {
            "dockerfiles": "dockerfile_records",
            "build_stages": "build_stage_records",
            "build_commands": "build_command_records",
            "build_results": "build_result_records",
            "dependency_declarations": "dependency_declaration_records",
            "base_image_lineage": "base_image_lineage_records",
        }
        for container in containers:
            for alias in aliases:
                if alias not in container:
                    continue
                records = _bounded_records(container[alias])
                if records:
                    key = canonical_aliases.get(alias, alias)
                    aggregated.setdefault(key, []).extend(deepcopy(list(records)))
        if aggregated:
            return aggregated

    for container in containers:
        for alias in aliases:
            if alias not in container:
                continue
            value = container[alias]
            if isinstance(value, Mapping) and isinstance(value.get("provider_inputs"), Mapping):
                value = value["provider_inputs"]
            if isinstance(value, Mapping) and provider_id in value and isinstance(value[provider_id], Mapping):
                value = value[provider_id]
            if provider_id == "dependency-graph" and isinstance(value, Mapping):
                nested = {
                    key: deepcopy(value[key])
                    for key in ("declarations", "resolutions", "installation_origins", "components", "edges")
                    if key in value
                }
                if any(_bounded_records(child) for child in nested.values()):
                    return nested
            if isinstance(value, Mapping) and "records" in value and len(value) <= 4:
                value = value["records"]
            records = _bounded_records(value)
            if records:
                canonical_alias = {
                    "component_records": "components",
                    "package_records": "package_evidence",
                    "artifact_records": "artifacts",
                    "maven_metadata_records": "metadata_records",
                }.get(alias, alias)
                result = {canonical_alias: deepcopy(value)} if isinstance(value, (list, tuple, Mapping)) else {}
                if provider_id in {"package-context", "candidate-availability"} and records:
                    for kind in ("component", "candidate", "resource"):
                        ref = records[0].get(f"{kind}_ref")
                        if isinstance(ref, Mapping):
                            ref = ref.get(f"{kind}_id")
                        if ref is not None:
                            result[f"{kind}_ref"] = deepcopy(ref)
                return result

    # Acquisition result records commonly expose provider inputs as a mapping.
    for container in containers:
        for alias in aliases:
            value = container.get(alias)
            if isinstance(value, Mapping):
                nested = value.get("provider_inputs")
                if isinstance(nested, Mapping):
                    result = {key: deepcopy(child) for key, child in nested.items() if key in aliases or key in {"resource_usage", "raw_snapshot_ids", "input_transport"}}
                    if any(_bounded_records(result.get(key)) for key in aliases):
                        return result
    return {}


def _has_records(inputs: Mapping[str, Any], aliases: tuple[str, ...]) -> bool:
    return any(_bounded_records(inputs.get(alias)) for alias in aliases)


def _record_count(inputs: Mapping[str, Any], aliases: tuple[str, ...]) -> int:
    return sum(len(_bounded_records(inputs.get(alias))) for alias in aliases)


def _provider_allowed(policy: Mapping[str, Any], provider_id: str) -> bool:
    allow = policy.get("enabled_providers", policy.get("allowed_provider_ids", policy.get("auto_providers")))
    deny = policy.get("disabled_providers", policy.get("blocked_provider_ids", ()))
    if isinstance(allow, str):
        allow = (allow,)
    if isinstance(deny, str):
        deny = (deny,)
    if allow is not None and isinstance(allow, (list, tuple, set, frozenset)) and provider_id not in allow:
        return False
    return not (isinstance(deny, (list, tuple, set, frozenset)) and provider_id in deny)


@dataclass(frozen=True, slots=True)
class AcquisitionPlan(Sequence[Mapping[str, Any]]):
    """Task definitions plus non-publishable planning decisions."""

    task_definitions: tuple[Mapping[str, Any], ...] = ()
    gaps: tuple[Mapping[str, Any], ...] = ()
    decisions: tuple[Mapping[str, Any], ...] = ()

    def __iter__(self) -> Iterator[Mapping[str, Any]]:
        return iter(self.task_definitions)

    def __len__(self) -> int:
        return len(self.task_definitions)

    def __getitem__(self, index: int) -> Mapping[str, Any]:
        return self.task_definitions[index]

    def to_record(self) -> dict[str, Any]:
        return {
            "task_definitions": deepcopy(list(self.task_definitions)),
            "gaps": deepcopy(list(self.gaps)),
            "decisions": deepcopy(list(self.decisions)),
        }


@dataclass(frozen=True, slots=True)
class AcquisitionPlanContext:
    """Small context accepted by the pure planner and service adapters."""

    request_id: str
    target_image: Mapping[str, Any]
    trivy_report: Any
    finding_selection: Any = None
    supporting_evidence: Mapping[str, Any] = None  # type: ignore[assignment]
    collection_policy: Mapping[str, Any] = None  # type: ignore[assignment]
    provider_registry: StaticProviderRegistry = None  # type: ignore[assignment]
    limits: ResourceLimits | Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.request_id, str) or not self.request_id:
            raise AcquisitionPlanningError("request_id must be a non-empty string")
        _as_mapping(self.target_image, "target_image")
        _as_mapping(self.supporting_evidence or {}, "supporting_evidence")
        _as_mapping(self.collection_policy or {}, "collection_policy")


class AutomaticAcquisitionPlanner:
    """Select applicable frozen-v1 provider tasks without selecting a strategy."""

    _PRIORITY = (
        "trivy-image-binding",
        "component-identity",
        "package-context",
        "candidate-availability",
        "maven-registry-metadata",
        "dependency-graph",
        "artifact-inspection",
        "advisory-lookup",
        "build-context",
        "runtime-observation",
    )

    _SOURCES = {
        "component-identity": ("component_records", "components"),
        "package-context": ("package_records", "package_context", "package_evidence", "packages"),
        "candidate-availability": ("availability", "availability_records", "candidate_availability"),
        "maven-registry-metadata": ("metadata_records", "maven_metadata_records", "maven_metadata"),
        "dependency-graph": (
            "dependency_records", "graph_records", "dependencies",
            "declarations", "resolutions", "installation_origins", "components", "edges",
        ),
        "artifact-inspection": ("artifact_records", "artifacts"),
        "advisory-lookup": ("advisories", "advisory_records"),
        "build-context": (
            "dockerfile_records", "dockerfiles", "build_stage_records", "build_stages",
            "build_command_records", "build_commands", "build_result_records", "build_results",
            "dependency_declaration_records",
            "dependency_declarations", "base_image_lineage_records", "base_image_lineage",
        ),
        "runtime-observation": (
            "process_records", "runtime_process_records", "library_records", "runtime_library_records",
            "endpoint_records", "runtime_endpoint_records", "runtime_identity_records",
            "container_identity_records", "component_usage_records", "filesystem_presence_records",
        ),
    }

    def __init__(self, provider_registry: StaticProviderRegistry | None = None) -> None:
        self.provider_registry = provider_registry

    def plan(self, context: Any) -> AcquisitionPlan:
        policy = dict(getattr(context, "collection_policy", {}) or {})
        explicit = next((policy.get(key) for key in _EXPLICIT_TASK_KEYS if key in policy), None)
        if explicit is not None:
            if not isinstance(explicit, list):
                raise AcquisitionPlanningError("collection policy task definitions must be a list")
            return AcquisitionPlan(
                task_definitions=tuple(deepcopy(item) for item in explicit),
                decisions=({"decision": "EXPLICIT_TASK_DEFINITIONS", "count": len(explicit)},),
            )

        registry = self.provider_registry or getattr(context, "provider_registry", None)
        if not isinstance(registry, StaticProviderRegistry):
            raise AcquisitionPlanningError("provider_registry must be a StaticProviderRegistry")
        target = _as_mapping(getattr(context, "target_image", {}), "target_image")
        support = _as_mapping(getattr(context, "supporting_evidence", {}) or {}, "supporting_evidence")
        report = getattr(context, "trivy_report", None)
        limits_value = getattr(context, "limits", None)
        limits = limits_value if isinstance(limits_value, ResourceLimits) else ResourceLimits.from_mapping(limits_value)
        max_records = max(1, limits.max_candidates or 1)
        has_os, has_maven, has_vulnerability = _report_profile(report, max_records=max_records)
        trivy = [spec for spec in registry.specifications() if TRIVY_CAPABILITY in spec.capabilities]
        requested_trivy = policy.get("trivy_provider_id")
        if requested_trivy is not None:
            trivy = [spec for spec in trivy if spec.provider_id == requested_trivy]
        if len(trivy) != 1:
            raise AcquisitionPlanningError("exactly one Trivy import provider must be registered")
        trivy_spec = trivy[0]

        decisions: list[dict[str, Any]] = []
        gaps: list[dict[str, Any]] = []
        selected: list[tuple[Any, dict[str, Any], int]] = []
        selected_ids: dict[str, str] = {}

        def add_gap(provider_id: str, reason: str, predicates: Sequence[str], source_keys: Sequence[str], status: str = "UNAVAILABLE") -> None:
            gap = {
                "provider_id": provider_id,
                "decision": status,
                "reason": reason,
                "required_predicates": list(predicates),
                "required_source_keys": list(source_keys),
            }
            gaps.append(gap)
            decisions.append(deepcopy(gap))

        def add_task(spec: Any, *, inputs: Mapping[str, Any], priority: int, predicates: Sequence[str], prerequisite: str | None = None) -> None:
            if not _provider_allowed(policy, spec.provider_id):
                add_gap(spec.provider_id, "provider is restricted by collection policy", predicates, (), "POLICY_BLOCKED")
                return
            provider_limits = policy.get("provider_limits", {})
            provider_limit = provider_limits.get(spec.provider_id) if isinstance(provider_limits, Mapping) else None
            if isinstance(provider_limit, Mapping) and provider_limit.get("enabled") is False:
                add_gap(spec.provider_id, "provider is disabled by collection policy", predicates, (), "POLICY_BLOCKED")
                return
            override = policy.get("provider_predicates", {})
            requested = override.get(spec.provider_id) if isinstance(override, Mapping) else None
            requested = tuple(requested) if isinstance(requested, (list, tuple)) and requested else tuple(predicates)
            unsupported = sorted(set(requested) - set(spec.supported_predicates))
            if unsupported:
                add_gap(spec.provider_id, f"policy requests unsupported predicates: {unsupported}", requested, (), "POLICY_BLOCKED")
                return
            effective_timeout = min(spec.timeout_seconds, limits.max_provider_timeout_seconds)
            if isinstance(provider_limit, Mapping) and "timeout_seconds" in provider_limit:
                effective_timeout = min(effective_timeout, int(provider_limit["timeout_seconds"]))
            if effective_timeout < 1:
                add_gap(spec.provider_id, "provider timeout is unavailable within limits", requested, (), "LIMIT_EXCEEDED")
                return
            seed = {"request_id": getattr(context, "request_id"), "provider_id": spec.provider_id, "predicates": list(requested), "inputs": inputs}
            task_id = _uuid({"planner": "automatic-acquisition-v1", **seed})
            prereqs = [] if prerequisite is None else [{"kind": "task", "task_definition_id": prerequisite}]
            task = {
                "task_definition_id": task_id,
                "name": f"Acquire {spec.provider_id}",
                "provider_id": spec.provider_id,
                "provider_version": spec.provider_version,
                "provider_kind": spec.provider_kind,
                "requested_predicates": list(requested),
                "prerequisites": prereqs,
                "read_only": True,
                "timeout_seconds": effective_timeout,
                "retry_policy": {"max_attempts": 1},
                "inputs": deepcopy(dict(inputs)),
            }
            selected.append((spec, task, priority))
            selected_ids[spec.provider_id] = task_id
            decisions.append({"provider_id": spec.provider_id, "decision": "SELECTED", "task_definition_id": task_id})

        add_task(trivy_spec, inputs={}, priority=-1, predicates=tuple(trivy_spec.supported_predicates))
        trivy_id = selected_ids.get(trivy_spec.provider_id)
        if trivy_id is None:
            # Do not construct downstream tasks with a prerequisite that was
            # rejected by policy; preserve the explicit planning gap instead.
            return AcquisitionPlan(gaps=tuple(deepcopy(gap) for gap in gaps), decisions=tuple(deepcopy(decision) for decision in decisions))

        image_spec = _spec(registry, "trivy-image-binding")
        image_values = {key: target[key] for key in ("reference", "requested_reference", "digest", "registry_manifest_digest", "trivy_artifact_id") if key in target}
        if image_spec is not None and image_values:
            image_inputs: dict[str, Any] = {"target_image": image_values}
            image_observations = support.get("image_observations")
            if isinstance(image_observations, (list, tuple)) and image_observations:
                image_inputs["observations"] = deepcopy(list(image_observations))
            target_subject_id = target.get("identity_id", target.get("target_id"))
            if isinstance(target_subject_id, str) and target_subject_id:
                image_inputs["target_subject_id"] = target_subject_id
            add_task(image_spec, inputs=image_inputs, priority=0, predicates=image_spec.supported_predicates, prerequisite=trivy_id)
        elif image_spec is not None:
            add_gap(image_spec.provider_id, "target image has no bindable reference or digest", image_spec.supported_predicates, ("target_image",))

        applicable: list[tuple[str, bool, str]] = [
            ("component-identity", has_os or has_maven, "Trivy report contains no OS or Maven component"),
            ("package-context", has_os, "Trivy report contains no OS package component"),
            ("candidate-availability", has_os, "Trivy report contains no OS package component"),
            ("maven-registry-metadata", has_maven, "Trivy report contains no Maven component"),
            ("dependency-graph", has_maven, "Trivy report contains no Maven component"),
            ("artifact-inspection", has_maven, "Trivy report contains no Maven component"),
            ("advisory-lookup", has_vulnerability, "Trivy report contains no vulnerability finding"),
        ]
        for priority, (provider_id, is_applicable, not_applicable_reason) in enumerate(applicable, start=1):
            spec = _spec(registry, provider_id)
            if spec is None:
                continue
            aliases = self._SOURCES[provider_id]
            if not is_applicable:
                decisions.append({"provider_id": provider_id, "decision": "NOT_APPLICABLE", "reason": not_applicable_reason})
                continue
            inputs = _provider_inputs(support, provider_id, aliases)
            if not inputs or not _has_records(inputs, aliases):
                add_gap(provider_id, "no provider-compatible acquisition records are available", spec.supported_predicates, aliases)
                continue
            count = _record_count(inputs, aliases)
            if count > limits.max_candidates or count > limits.max_candidate_expansions:
                add_gap(provider_id, "available records exceed collection limits", spec.supported_predicates, aliases, "LIMIT_EXCEEDED")
                continue
            add_task(spec, inputs=inputs, priority=priority, predicates=spec.supported_predicates, prerequisite=trivy_id)

        build_context_spec = _spec(registry, "build-context")
        if build_context_spec is not None:
            build_context_inputs = _provider_inputs(support, "build-context", self._SOURCES["build-context"])
            if _has_records(build_context_inputs, ("dependency_declaration_records", "dependency_declarations")):
                add_task(
                    build_context_spec,
                    inputs=build_context_inputs,
                    priority=len(applicable) + 1,
                    predicates=build_context_spec.supported_predicates,
                    prerequisite=trivy_id,
                )
            else:
                decisions.append({
                    "provider_id": "build-context",
                    "decision": "NOT_APPLICABLE",
                    "reason": "no application dependency declarations are available",
                })

        max_tasks = policy.get("max_tasks", None)
        if max_tasks is None and isinstance(limits_value, Mapping):
            max_tasks = limits_value.get("max_tasks")
        if max_tasks is None:
            max_tasks = len(selected)
        if not isinstance(max_tasks, int) or isinstance(max_tasks, bool) or max_tasks < 1:
            max_tasks = 0
        selected.sort(key=lambda item: (item[2], item[0].provider_id))
        if len(selected) > max_tasks:
            kept = selected[:max_tasks]
            for spec, task, _priority in selected[max_tasks:]:
                gaps.append({
                    "provider_id": spec.provider_id,
                    "decision": "LIMIT_EXCEEDED",
                    "reason": "automatic task count exceeds max_tasks",
                    "required_predicates": list(task["requested_predicates"]),
                    "required_source_keys": list(self._SOURCES.get(spec.provider_id, ())),
                })
                decisions.append(deepcopy(gaps[-1]))
            selected = kept
        return AcquisitionPlan(
            task_definitions=tuple(deepcopy(task) for _specification, task, _priority in selected),
            gaps=tuple(deepcopy(gap) for gap in gaps),
            decisions=tuple(deepcopy(decision) for decision in decisions),
        )


def _spec(registry: StaticProviderRegistry, provider_id: str) -> Any | None:
    try:
        return registry.get(provider_id)
    except LookupError:
        return None


AutomaticTaskPlanner = AutomaticAcquisitionPlanner
AcquisitionPlanner = AutomaticAcquisitionPlanner


def plan_acquisition_tasks(context: Any, *, provider_registry: StaticProviderRegistry | None = None) -> AcquisitionPlan:
    """Pure convenience function for callers that do not retain a planner."""

    return AutomaticAcquisitionPlanner(provider_registry).plan(context)


__all__ = [
    "AcquisitionPlan",
    "AcquisitionPlanContext",
    "AcquisitionPlanner",
    "AcquisitionPlanningError",
    "AutomaticAcquisitionPlanner",
    "AutomaticTaskPlanner",
    "TRIVY_CAPABILITY",
    "plan_acquisition_tasks",
]
