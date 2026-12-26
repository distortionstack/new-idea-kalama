"""Read-only provider context and bounded resource accounting."""

from __future__ import annotations

from copy import deepcopy
from threading import RLock
from typing import Any, Mapping

from standalone_evidence_collector.serialization.canonical import canonicalize

from .models import READ_ONLY_OPERATIONS, ResourceLimits


class ProviderBoundaryError(RuntimeError):
    """Base error for provider capability or resource boundary violations."""


class OperationNotAllowedError(ProviderBoundaryError, PermissionError):
    """A provider attempted an operation not declared for its work package."""


class ResourceLimitExceededError(ProviderBoundaryError):
    """A provider exceeded a work-package resource ceiling."""


class ResourceLedger:
    """Thread-safe aggregate resource usage for one scheduler run."""

    _RESOURCES = (
        "candidates",
        "candidate_expansions",
        "network_requests",
        "download_bytes",
        "snapshot_bytes",
    )

    def __init__(
        self,
        limits: ResourceLimits,
        *,
        additional_limits: Mapping[str, int] | None = None,
        additional_usage: Mapping[str, int] | None = None,
    ) -> None:
        if not isinstance(limits, ResourceLimits):
            raise TypeError("limits must be ResourceLimits")
        self._limits = limits
        additional_limits = dict(additional_limits or {})
        additional_usage = dict(additional_usage or {})
        if set(additional_usage) - set(additional_limits):
            raise ValueError("additional usage requires a matching limit")
        for resource, maximum in additional_limits.items():
            if resource in self._RESOURCES:
                raise ValueError(f"additional resource duplicates built-in resource: {resource}")
            if not isinstance(maximum, int) or maximum < 0:
                raise ValueError("additional resource limits must be non-negative integers")
            used = additional_usage.get(resource, 0)
            if not isinstance(used, int) or used < 0 or used > maximum:
                raise ValueError("additional resource usage must be within its limit")
        self._usage = {
            resource: getattr(limits, f"used_{resource}")
            for resource in self._RESOURCES
        }
        self._usage.update({resource: additional_usage.get(resource, 0) for resource in additional_limits})
        self._additional_limits = additional_limits
        self._exhausted: set[str] = set()
        self._lock = RLock()

    @property
    def limits(self) -> ResourceLimits:
        return self._limits

    @property
    def usage(self) -> Mapping[str, int]:
        with self._lock:
            return dict(self._usage)

    @property
    def exhausted_limits(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._exhausted))

    def consume(self, resource: str, amount: int = 1) -> None:
        if resource not in self._usage:
            raise ValueError(f"unknown resource: {resource}")
        if not isinstance(amount, int) or amount < 0:
            raise ValueError("resource amount must be a non-negative integer")
        with self._lock:
            maximum = (
                getattr(self._limits, f"max_{resource}")
                if resource in self._RESOURCES
                else self._additional_limits[resource]
            )
            if self._usage[resource] + amount > maximum:
                self._exhausted.add(resource)
                raise ResourceLimitExceededError(f"{resource} limit exceeded")
            self._usage[resource] += amount


class _ReadOnlyIdentity:
    __slots__ = ("_registry", "_context")

    def __init__(self, registry: Any, context: "ProviderContext") -> None:
        object.__setattr__(self, "_registry", registry)
        object.__setattr__(self, "_context", context)

    def __getattribute__(self, name: str) -> Any:
        if name.startswith("_") and not (name.startswith("__") and name.endswith("__")):
            raise AttributeError(name)
        return object.__getattribute__(self, name)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("provider identity views are immutable")

    def subject(self, subject_id: str) -> dict[str, Any]:
        context = object.__getattribute__(self, "_context")
        object.__getattribute__(context, "_require")("identity.subject")
        registry = object.__getattribute__(self, "_registry")
        return deepcopy(registry.subject(subject_id))

    def candidate(self, candidate_id: str) -> dict[str, Any]:
        context = object.__getattribute__(self, "_context")
        object.__getattribute__(context, "_require")("identity.candidate")
        context.consume("candidates")
        registry = object.__getattribute__(self, "_registry")
        return deepcopy(registry.candidate(candidate_id))

    def resource(self, resource_id: str) -> dict[str, Any]:
        context = object.__getattribute__(self, "_context")
        object.__getattribute__(context, "_require")("identity.resource")
        registry = object.__getattribute__(self, "_registry")
        return deepcopy(registry.resource(resource_id))

    def find_candidate(self, candidate_key: Mapping[str, Any]) -> dict[str, Any]:
        context = object.__getattribute__(self, "_context")
        object.__getattribute__(context, "_require")("identity.find_candidate")
        context.consume("candidates")
        registry = object.__getattribute__(self, "_registry")
        return deepcopy(registry.find_candidate(candidate_key))

    def find_resource(self, resource_key: Mapping[str, Any]) -> dict[str, Any]:
        context = object.__getattribute__(self, "_context")
        object.__getattribute__(context, "_require")("identity.find_resource")
        registry = object.__getattribute__(self, "_registry")
        return deepcopy(registry.find_resource(resource_key))

    def resources_for_candidate(self, candidate_id: str) -> tuple[dict[str, Any], ...]:
        context = object.__getattribute__(self, "_context")
        object.__getattribute__(context, "_require")("identity.resources_for_candidate")
        registry = object.__getattribute__(self, "_registry")
        return tuple(deepcopy(item) for item in registry.resources_for_candidate(candidate_id))

    def records(self) -> dict[str, list[dict[str, Any]]]:
        context = object.__getattribute__(self, "_context")
        object.__getattribute__(context, "_require")("identity.records")
        registry = object.__getattribute__(self, "_registry")
        records = deepcopy(registry.records())
        context.consume("candidates", len(records.get("candidates", [])))
        return records


class _ReadOnlyStorage:
    __slots__ = ("_store", "_context")

    def __init__(self, store: Any, context: "ProviderContext") -> None:
        object.__setattr__(self, "_store", store)
        object.__setattr__(self, "_context", context)

    def __getattribute__(self, name: str) -> Any:
        if name.startswith("_") and not (name.startswith("__") and name.endswith("__")):
            raise AttributeError(name)
        return object.__getattribute__(self, name)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("provider storage views are immutable")

    def get_source(self, source_identity_id: str) -> dict[str, Any] | None:
        context = object.__getattribute__(self, "_context")
        object.__getattribute__(context, "_require")("storage.source")
        store = object.__getattribute__(self, "_store")
        return deepcopy(store.get_source(source_identity_id))

    def get_acquisition(self, acquisition_event_id: str) -> dict[str, Any] | None:
        context = object.__getattribute__(self, "_context")
        object.__getattribute__(context, "_require")("storage.acquisition")
        store = object.__getattribute__(self, "_store")
        return deepcopy(store.get_acquisition(acquisition_event_id))

    def get_content(self, content_identity_id: str) -> dict[str, Any] | None:
        context = object.__getattribute__(self, "_context")
        object.__getattribute__(context, "_require")("storage.content_metadata")
        store = object.__getattribute__(self, "_store")
        return deepcopy(store.get_content(content_identity_id))

    def read_content(self, content_identity_id: str) -> bytes:
        context = object.__getattribute__(self, "_context")
        object.__getattribute__(context, "_require")("storage.read_content")
        store = object.__getattribute__(self, "_store")
        data = store.read_content(content_identity_id)
        context.consume("snapshot_bytes", len(data))
        return bytes(data)

    def get_snapshot(self, snapshot_identity_id: str) -> dict[str, Any] | None:
        context = object.__getattribute__(self, "_context")
        object.__getattribute__(context, "_require")("storage.snapshot")
        store = object.__getattribute__(self, "_store")
        return deepcopy(store.get_snapshot(snapshot_identity_id))

    def get_evidence_reference(self, evidence_reference_id: str) -> dict[str, Any] | None:
        context = object.__getattribute__(self, "_context")
        object.__getattribute__(context, "_require")("storage.evidence_reference")
        store = object.__getattribute__(self, "_store")
        return deepcopy(store.get_evidence_reference(evidence_reference_id))

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        context = object.__getattribute__(self, "_context")
        object.__getattribute__(context, "_require")("storage.task")
        store = object.__getattribute__(self, "_store")
        return deepcopy(store.get_task(task_id))

    def get_attempt(self, attempt_id: str) -> dict[str, Any] | None:
        context = object.__getattribute__(self, "_context")
        object.__getattribute__(context, "_require")("storage.attempt")
        store = object.__getattribute__(self, "_store")
        return deepcopy(store.get_attempt(attempt_id))


class ProviderContext:
    """Capability-limited views over G2 identity/storage services."""

    __slots__ = ("_allowed_operations", "_limits", "_ledger", "identity", "storage")

    def __init__(
        self,
        identity_registry: Any,
        evidence_store: Any,
        *,
        allowed_operations: set[str] | frozenset[str],
        limits: ResourceLimits,
        ledger: ResourceLedger | None = None,
    ) -> None:
        operations = frozenset(allowed_operations)
        if not operations <= READ_ONLY_OPERATIONS:
            raise ValueError("context operations must be approved read-only operations")
        if not isinstance(limits, ResourceLimits):
            raise TypeError("limits must be ResourceLimits")
        if ledger is not None and ledger.limits != limits:
            raise ValueError("ledger limits must match context limits")
        ledger = ledger or ResourceLedger(limits)
        object.__setattr__(self, "_allowed_operations", operations)
        object.__setattr__(self, "_limits", limits)
        object.__setattr__(self, "_ledger", ledger)
        object.__setattr__(self, "identity", _ReadOnlyIdentity(identity_registry, self))
        object.__setattr__(self, "storage", _ReadOnlyStorage(evidence_store, self))

    def __getattribute__(self, name: str) -> Any:
        if name.startswith("_") and not (name.startswith("__") and name.endswith("__")):
            raise AttributeError(name)
        return object.__getattribute__(self, name)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("provider contexts are immutable")

    @property
    def usage(self) -> Mapping[str, int]:
        return object.__getattribute__(self, "_ledger").usage

    @property
    def allowed_operations(self) -> frozenset[str]:
        return object.__getattribute__(self, "_allowed_operations")

    def _require(self, operation: str) -> None:
        if operation not in object.__getattribute__(self, "_allowed_operations"):
            raise OperationNotAllowedError(operation)

    def consume(self, resource: str, amount: int = 1) -> None:
        object.__getattribute__(self, "_ledger").consume(resource, amount)

    def canonicalize(self, value: Any) -> Any:
        object.__getattribute__(self, "_require")("canonicalize")
        return canonicalize(value)


__all__ = [
    "OperationNotAllowedError",
    "ProviderBoundaryError",
    "ProviderContext",
    "ResourceLedger",
    "ResourceLimitExceededError",
]
