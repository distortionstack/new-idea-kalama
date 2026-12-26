"""Typed contracts for the standalone Evidence Collector provider boundary."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping, Protocol, TYPE_CHECKING

from standalone_evidence_collector.validation.identifiers import validate_uuid_v4

if TYPE_CHECKING:
    from .context import ProviderContext


READ_ONLY_OPERATIONS = frozenset(
    {
        "identity.subject",
        "identity.candidate",
        "identity.resource",
        "identity.find_candidate",
        "identity.find_resource",
        "identity.resources_for_candidate",
        "identity.records",
        "storage.source",
        "storage.acquisition",
        "storage.content_metadata",
        "storage.read_content",
        "storage.snapshot",
        "storage.evidence_reference",
        "storage.task",
        "storage.attempt",
        "canonicalize",
    }
)

PROVIDER_KINDS = frozenset(
    {
        "local_file",
        "filesystem",
        "runtime",
        "container",
        "scanner",
        "registry",
        "package_manager",
        "artifact",
        "manual",
    }
)

PREREQUISITE_KINDS = frozenset({"predicate", "task", "resource", "capability"})
RESOURCE_TYPES = frozenset(
    {"file", "directory", "image", "container", "package", "artifact", "repository", "endpoint", "command", "other"}
)


class Provider(Protocol):
    """The only provider entry point supported by the static registry."""

    def collect(self, context: "ProviderContext", work_package: "ProviderWorkPackage") -> Any:
        ...


def _tuple_of_strings(value: Any, field_name: str, *, required: bool = False) -> tuple[str, ...]:
    if value is None:
        if required:
            raise ValueError(f"{field_name} is required")
        return ()
    if isinstance(value, (str, bytes)):
        raise TypeError(f"{field_name} must be a sequence of strings")
    values = tuple(value)
    if any(not isinstance(item, str) or not item for item in values):
        raise ValueError(f"{field_name} must contain non-empty strings")
    if len(values) != len(set(values)):
        raise ValueError(f"{field_name} must not contain duplicates")
    return values


def _validate_prerequisite(value: Mapping[str, Any], field_name: str) -> None:
    kind = value.get("kind")
    if kind not in PREREQUISITE_KINDS:
        raise ValueError(f"{field_name}.kind is unsupported")
    required = {
        "predicate": ("predicate", "operator", "expected"),
        "task": ("task_definition_id",),
        "resource": ("resource_type",),
        "capability": ("capability",),
    }[kind]
    missing = [name for name in required if name not in value]
    if missing:
        raise ValueError(f"{field_name} is missing {missing[0]}")
    if kind == "task":
        validate_uuid_v4(value["task_definition_id"], field=f"{field_name}.task_definition_id")
    elif kind == "resource":
        if value["resource_type"] not in RESOURCE_TYPES:
            raise ValueError(f"{field_name}.resource_type is unsupported")
        if "resource_id" in value:
            validate_uuid_v4(value["resource_id"], field=f"{field_name}.resource_id")
    elif kind == "capability" and (not isinstance(value["capability"], str) or not value["capability"]):
        raise ValueError(f"{field_name}.capability must be a non-empty string")
    elif kind == "predicate":
        if not isinstance(value["predicate"], str) or not value["predicate"]:
            raise ValueError(f"{field_name}.predicate must be a non-empty string")
        if value["operator"] not in {"exists", "equals", "not_equals", "contains", "greater_than", "less_than"}:
            raise ValueError(f"{field_name}.operator is unsupported")
        if not isinstance(value["expected"], Mapping):
            raise ValueError(f"{field_name}.expected must be a typed value")


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    max_attempts: int = 1
    retryable_error_codes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.max_attempts, int) or self.max_attempts < 1:
            raise ValueError("max_attempts must be a positive integer")
        object.__setattr__(self, "retryable_error_codes", _tuple_of_strings(self.retryable_error_codes, "retryable_error_codes"))

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | None) -> "RetryPolicy":
        if value is None:
            return cls()
        if not isinstance(value, Mapping):
            raise TypeError("retry_policy must be a mapping")
        return cls(
            max_attempts=value.get("max_attempts", 1),
            retryable_error_codes=_tuple_of_strings(value.get("retryable_error_codes", ()), "retryable_error_codes"),
        )


@dataclass(frozen=True, slots=True)
class ResourceLimits:
    """Per-work-package ceilings and usage counters."""

    max_candidates: int = 0
    max_candidate_expansions: int = 0
    max_network_requests: int = 0
    max_download_bytes: int = 0
    max_snapshot_bytes: int = 0
    max_collection_duration_seconds: int = 1
    max_parallelism: int = 1
    max_provider_timeout_seconds: int = 1
    max_retries_per_task: int = 0
    used_candidates: int = 0
    used_candidate_expansions: int = 0
    used_network_requests: int = 0
    used_download_bytes: int = 0
    used_snapshot_bytes: int = 0

    def __post_init__(self) -> None:
        for name in self.__dataclass_fields__:
            value = getattr(self, name)
            if not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        for name in ("max_collection_duration_seconds", "max_parallelism", "max_provider_timeout_seconds"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be a positive integer")
        for resource in (
            "candidates",
            "candidate_expansions",
            "network_requests",
            "download_bytes",
            "snapshot_bytes",
        ):
            if getattr(self, f"used_{resource}") > getattr(self, f"max_{resource}"):
                raise ValueError(f"used_{resource} exceeds max_{resource}")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | None) -> "ResourceLimits":
        if value is None:
            return cls()
        if not isinstance(value, Mapping):
            raise TypeError("limits must be a mapping")
        fields = {name: value[name] for name in cls.__dataclass_fields__ if name in value}
        return cls(**fields)


@dataclass(frozen=True, slots=True)
class ProviderWorkPackage:
    """Immutable provider input assembled by the scheduler boundary."""

    request_id: str
    task_id: str
    attempt_id: str
    provider_id: str
    inputs: Mapping[str, Any]
    requested_predicates: tuple[str, ...]
    prerequisites: tuple[Mapping[str, Any], ...] = ()
    allowed_operations: frozenset[str] = frozenset()
    limits: ResourceLimits = field(default_factory=ResourceLimits)
    timeout_seconds: int = 1
    retry_policy: RetryPolicy = field(default_factory=RetryPolicy)

    def __post_init__(self) -> None:
        for name in ("request_id", "task_id", "attempt_id"):
            validate_uuid_v4(getattr(self, name), field=name)
        if not isinstance(self.provider_id, str) or not self.provider_id:
            raise ValueError("provider_id must be a non-empty string")
        if not isinstance(self.inputs, Mapping):
            raise TypeError("inputs must be a mapping")
        object.__setattr__(self, "inputs", MappingProxyType(deepcopy(dict(self.inputs))))
        object.__setattr__(self, "requested_predicates", _tuple_of_strings(self.requested_predicates, "requested_predicates", required=True))
        if not isinstance(self.prerequisites, (tuple, list)):
            raise TypeError("prerequisites must be a sequence")
        prerequisites = []
        for index, prerequisite in enumerate(self.prerequisites):
            if not isinstance(prerequisite, Mapping):
                raise TypeError(f"prerequisites[{index}] must be a mapping")
            _validate_prerequisite(prerequisite, f"prerequisites[{index}]")
            prerequisites.append(MappingProxyType(deepcopy(dict(prerequisite))))
        object.__setattr__(self, "prerequisites", tuple(prerequisites))
        operations = frozenset(self.allowed_operations)
        if not operations <= READ_ONLY_OPERATIONS:
            unknown = sorted(operations - READ_ONLY_OPERATIONS)
            raise ValueError(f"unsupported or non-read-only operations: {unknown}")
        object.__setattr__(self, "allowed_operations", operations)
        if not isinstance(self.limits, ResourceLimits):
            raise TypeError("limits must be ResourceLimits")
        if not isinstance(self.timeout_seconds, int) or self.timeout_seconds < 1:
            raise ValueError("timeout_seconds must be a positive integer")
        if self.timeout_seconds > self.limits.max_provider_timeout_seconds:
            raise ValueError("timeout_seconds exceeds max_provider_timeout_seconds")
        if not isinstance(self.retry_policy, RetryPolicy):
            raise TypeError("retry_policy must be RetryPolicy")
        if self.retry_policy.max_attempts - 1 > self.limits.max_retries_per_task:
            raise ValueError("retry_policy exceeds max_retries_per_task")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "ProviderWorkPackage":
        if not isinstance(value, Mapping):
            raise TypeError("work package must be a mapping")
        return cls(
            request_id=value["request_id"],
            task_id=value["task_id"],
            attempt_id=value["attempt_id"],
            provider_id=value["provider_id"],
            inputs=value.get("inputs", {}),
            requested_predicates=tuple(value["requested_predicates"]),
            prerequisites=tuple(value.get("prerequisites", ())),
            allowed_operations=frozenset(value.get("allowed_operations", ())),
            limits=ResourceLimits.from_mapping(value.get("limits")),
            timeout_seconds=value.get("timeout_seconds", 1),
            retry_policy=RetryPolicy.from_mapping(value.get("retry_policy")),
        )


@dataclass(frozen=True)
class ProviderSpec:
    provider_id: str
    provider_version: str
    provider_kind: str
    provider: Provider
    supported_predicates: tuple[str, ...]
    capabilities: tuple[str, ...] = ()
    allowed_operations: frozenset[str] = frozenset()
    read_only: bool = True
    timeout_seconds: int = 1
    retry_policy: RetryPolicy = field(default_factory=RetryPolicy)

    def __post_init__(self) -> None:
        for name in ("provider_id", "provider_version"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name):
                raise ValueError(f"{name} must be a non-empty string")
        if self.provider_kind not in PROVIDER_KINDS:
            raise ValueError(f"unsupported provider_kind: {self.provider_kind}")
        if not callable(getattr(self.provider, "collect", None)):
            raise TypeError("provider must expose collect(context, work_package)")
        object.__setattr__(self, "supported_predicates", _tuple_of_strings(self.supported_predicates, "supported_predicates", required=True))
        capabilities = _tuple_of_strings(self.capabilities, "capabilities")
        object.__setattr__(self, "capabilities", tuple(sorted(capabilities)))
        operations = frozenset(self.allowed_operations)
        if not operations <= READ_ONLY_OPERATIONS:
            raise ValueError("provider operations must be declared read-only")
        object.__setattr__(self, "allowed_operations", operations)
        if self.read_only is not True:
            raise ValueError("providers must be read-only")
        if not isinstance(self.timeout_seconds, int) or self.timeout_seconds < 1:
            raise ValueError("timeout_seconds must be a positive integer")
        if not isinstance(self.retry_policy, RetryPolicy):
            raise TypeError("retry_policy must be RetryPolicy")

    @property
    def name(self) -> str:
        return self.provider_id

    def scheduler_prerequisites(self) -> tuple[dict[str, str], ...]:
        return tuple({"kind": "capability", "capability": item} for item in self.capabilities)


@dataclass(frozen=True)
class ObservationBatch:
    observations: tuple[Mapping[str, Any], ...]

    @property
    def output_type(self) -> str:
        return "observation_batch"

    def to_record(self) -> dict[str, Any]:
        return {"output_type": self.output_type, "observations": deepcopy(list(self.observations))}


@dataclass(frozen=True)
class ProviderResult:
    provider_result_id: str
    task_id: str
    attempt_id: str
    provider_name: str
    provider_version: str
    status: str
    output: Mapping[str, Any] | ObservationBatch
    raw_snapshot_ids: tuple[str, ...]
    errors: tuple[Mapping[str, Any], ...] = ()
    warnings: tuple[Mapping[str, Any], ...] = ()
    elapsed_seconds: float = 0.0
    capabilities: tuple[str, ...] = ()
    completed_at: str | None = None
    collection_metadata: Mapping[str, Any] | None = None

    def to_record(self) -> dict[str, Any]:
        output = self.output.to_record() if isinstance(self.output, ObservationBatch) else deepcopy(dict(self.output))
        value: dict[str, Any] = {
            "provider_result_id": self.provider_result_id,
            "task_id": self.task_id,
            "attempt_id": self.attempt_id,
            "provider_name": self.provider_name,
            "provider_version": self.provider_version,
            "status": self.status,
            "output": output,
            "raw_snapshot_ids": list(self.raw_snapshot_ids),
            "errors": deepcopy(list(self.errors)),
            "warnings": deepcopy(list(self.warnings)),
            "elapsed_seconds": self.elapsed_seconds,
        }
        if self.capabilities:
            value["capabilities"] = list(self.capabilities)
        if self.completed_at is not None:
            value["completed_at"] = self.completed_at
        if self.collection_metadata is not None:
            value["collection_metadata"] = deepcopy(dict(self.collection_metadata))
        return value


__all__ = [
    "ObservationBatch",
    "PROVIDER_KINDS",
    "PREREQUISITE_KINDS",
    "Provider",
    "ProviderResult",
    "ProviderSpec",
    "ProviderWorkPackage",
    "READ_ONLY_OPERATIONS",
    "ResourceLimits",
    "RetryPolicy",
    "RESOURCE_TYPES",
]
