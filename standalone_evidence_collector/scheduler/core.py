"""Bounded scheduler for the standalone Evidence Collector initial slice.

The scheduler owns ordering, budgets, lifecycle records, and publication.  It
does not discover providers, execute commands, or interpret provider output
beyond the frozen provider normalization boundary.
"""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor, TimeoutError as FutureTimeout
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
import time
from typing import Any, Callable, Mapping
from uuid import uuid4

from standalone_evidence_collector.providers import (
    ProviderContext,
    ProviderSpec,
    ProviderWorkPackage,
    ResourceLimits,
    RetryPolicy,
    StaticProviderRegistry,
    run_provider,
)
from standalone_evidence_collector.providers.context import ResourceLedger
from standalone_evidence_collector.storage import EvidenceStore
from standalone_evidence_collector.validation import (
    deterministic_hash_key,
    validate_uuid_v4,
)


SUCCESS_STATES = frozenset({"COLLECTED", "PARTIAL"})
PUBLISHABLE_ATTEMPT_STATES = SUCCESS_STATES | {"SUCCESS", "COMPLETED", "AVAILABLE"}
REJECTED_STATES = frozenset({"FAILED", "TIMEOUT", "BLOCKED", "SKIPPED", "NOT_APPLICABLE"})
RETRYABLE_DEFAULT = frozenset({"TIMEOUT", "PROVIDER_FAILED"})


class SchedulerError(RuntimeError):
    """Base scheduler error."""


class SchedulerValidationError(SchedulerError, ValueError):
    """The request or a work package is not dispatchable."""


class SchedulerBudgetError(SchedulerError, ValueError):
    """A request budget cannot admit the requested task set."""


@dataclass(frozen=True)
class PrerequisiteEvaluation:
    """One typed prerequisite evaluation against the current bundle state."""

    prerequisite: Mapping[str, Any]
    status: str
    reason: str = ""

    @property
    def satisfied(self) -> bool:
        return self.status == "SATISFIED"


@dataclass(frozen=True)
class SchedulerResult:
    """Scheduler output and the append-only records it produced."""

    bundle: Mapping[str, Any]
    tasks: tuple[Mapping[str, Any], ...]
    attempts: tuple[Mapping[str, Any], ...]
    provider_results: tuple[Mapping[str, Any], ...]
    errors: tuple[Mapping[str, Any], ...]
    warnings: tuple[Mapping[str, Any], ...]
    exhausted_limits: tuple[str, ...] = ()

    def __getitem__(self, key: str) -> Any:
        return self.as_bundle()[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self.as_bundle().get(key, default)

    def as_bundle(self) -> dict[str, Any]:
        return deepcopy(dict(self.bundle))


@dataclass(frozen=True)
class _Budget:
    limits: ResourceLimits
    max_tasks: int
    used_tasks: int


@dataclass
class _TaskRun:
    definition: Mapping[str, Any]
    task: dict[str, Any]
    attempts: list[dict[str, Any]]
    preflight_error: str | None = None
    last_result: dict[str, Any] | None = None
    retry_count: int = 0


class _EmptyIdentity:
    def records(self) -> dict[str, list[dict[str, Any]]]:
        return {"subjects": [], "candidates": [], "resources": []}


class _EmptyStorage:
    def get_task(self, task_id: str) -> None:
        return None

    def get_attempt(self, attempt_id: str) -> None:
        return None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _timestamp(clock: Callable[[], datetime]) -> str:
    value = clock()
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat().replace("+00:00", "Z")


def _new_uuid() -> str:
    return str(uuid4())


def _state(record: Mapping[str, Any]) -> str:
    return str(record.get("state", record.get("status", ""))).upper()


def _provider_result_has_publishable_output(provider_result: Mapping[str, Any]) -> bool:
    output = provider_result.get("output")
    if not isinstance(output, Mapping):
        return False
    output_type = output.get("output_type")
    if output_type == "observation_batch":
        return bool(output.get("observations"))
    if output_type == "fact_registry":
        registry = output.get("registry")
        return isinstance(registry, Mapping) and bool(registry.get("facts"))
    if output_type == "identity_batch":
        return True
    return False


def _attempt_is_publishable(
    attempt: Mapping[str, Any],
    provider_result: Mapping[str, Any] | None = None,
) -> bool:
    if not (
        _state(attempt) in PUBLISHABLE_ATTEMPT_STATES
        and str(attempt.get("fact_publication", "")).upper() == "ACCEPTED"
        and not attempt.get("superseded_by_attempt_id")
        and attempt.get("valid", True) is not False
        and str(attempt.get("validation_state", "VALID")).upper() not in {"INVALID", "REJECTED"}
    ):
        return False
    if provider_result is None:
        return True
    return (
        str(provider_result.get("status", "")).upper() in SUCCESS_STATES
        and _provider_result_has_publishable_output(provider_result)
    )


def _fact_records(bundle: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    registry = bundle.get("fact_registry")
    if isinstance(registry, Mapping) and isinstance(registry.get("facts"), list):
        return [item for item in registry["facts"] if isinstance(item, Mapping)]
    facts = bundle.get("facts", [])
    return [item for item in facts if isinstance(item, Mapping)] if isinstance(facts, list) else []


def _typed_value(value: Any) -> Any:
    return value.get("value") if isinstance(value, Mapping) and "value" in value else value


def _predicate_matches(fact: Mapping[str, Any], prerequisite: Mapping[str, Any], subjects: Mapping[str, Mapping[str, Any]]) -> bool:
    if fact.get("predicate") != prerequisite.get("predicate"):
        return False
    subject = fact.get("subject") if isinstance(fact.get("subject"), Mapping) else {}
    subject_id = subject.get("identity_id", fact.get("subject_ref", fact.get("subject_id")))
    expected_kind = prerequisite.get("subject_kind")
    if expected_kind:
        actual = subjects.get(subject_id, {}).get("subject_kind", subject.get("identity_kind", ""))
        if str(actual).upper() != str(expected_kind).upper():
            return False
    return True


def _predicate_satisfies(fact: Mapping[str, Any], prerequisite: Mapping[str, Any]) -> bool:
    operator = prerequisite.get("operator")
    actual = fact.get("value")
    expected = prerequisite.get("expected")
    if operator == "exists":
        return True
    if operator in {"equals", "not_equals"}:
        value = actual == expected
        return value if operator == "equals" else not value
    actual_value = _typed_value(actual)
    expected_value = _typed_value(expected)
    try:
        if operator == "contains":
            return expected_value in actual_value
        if operator == "greater_than":
            return actual_value > expected_value
        if operator == "less_than":
            return actual_value < expected_value
    except (TypeError, ValueError):
        return False
    return False


class Scheduler:
    """Run read-only provider tasks with bounded concurrency and local timeouts."""

    def __init__(
        self,
        provider_registry: StaticProviderRegistry,
        identity_registry: Any | None = None,
        evidence_store: EvidenceStore | None = None,
        *,
        clock: Callable[[], datetime] = _now,
        id_factory: Callable[[], str] = _new_uuid,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(provider_registry, StaticProviderRegistry):
            raise TypeError("provider_registry must be a StaticProviderRegistry")
        self.provider_registry = provider_registry
        self.identity_registry = identity_registry or _EmptyIdentity()
        self.evidence_store = evidence_store or _EmptyStorage()
        self.clock = clock
        self.id_factory = id_factory
        self.monotonic = monotonic

    def evaluate_prerequisites(
        self,
        prerequisites: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...],
        bundle: Mapping[str, Any],
        *,
        task_definition_id: str | None = None,
        provider_spec: ProviderSpec | None = None,
    ) -> tuple[PrerequisiteEvaluation, ...]:
        """Evaluate all typed prerequisites independently against bundle state."""

        subjects = {
            item.get("subject_id"): item
            for item in self._identity_records(bundle, "subjects")
            if isinstance(item, Mapping)
        }
        attempts = {
            item.get("attempt_id"): item
            for item in self._records(bundle, "attempts")
            if isinstance(item, Mapping)
        }
        provider_results = {
            item.get("attempt_id"): item
            for item in self._records(bundle, "provider_results")
            if isinstance(item, Mapping)
        }
        usable_facts = [
            fact
            for fact in _fact_records(bundle)
            if _attempt_is_publishable(
                attempts.get(fact.get("origin_attempt_id", fact.get("attempt_id")), {}),
                provider_results.get(fact.get("origin_attempt_id", fact.get("attempt_id"))),
            )
        ]
        definitions = {
            item.get("task_definition_id"): item
            for item in self._records(bundle.get("request", {}), "task_definitions")
            if isinstance(item, Mapping)
        }
        tasks = self._records(bundle, "tasks")
        evaluations: list[PrerequisiteEvaluation] = []
        for prerequisite in prerequisites:
            if not isinstance(prerequisite, Mapping):
                evaluations.append(PrerequisiteEvaluation({}, "INVALID", "prerequisite must be a mapping"))
                continue
            kind = prerequisite.get("kind")
            if kind == "predicate":
                matches = [fact for fact in usable_facts if _predicate_matches(fact, prerequisite, subjects)]
                if any(_predicate_satisfies(fact, prerequisite) and self._verification_matches(fact, prerequisite) for fact in matches):
                    evaluations.append(PrerequisiteEvaluation(prerequisite, "SATISFIED"))
                else:
                    evaluations.append(PrerequisiteEvaluation(prerequisite, "UNSATISFIED", "no independently publishable fact satisfies predicate"))
            elif kind == "task":
                required_id = prerequisite.get("task_definition_id")
                known_task = any(task.get("task_definition_id") == required_id for task in tasks)
                if required_id not in definitions and required_id != task_definition_id and not known_task:
                    evaluations.append(PrerequisiteEvaluation(prerequisite, "INVALID", "task prerequisite does not resolve"))
                    continue
                accepted = any(
                    task.get("task_definition_id") == required_id
                    and _state(task) in SUCCESS_STATES
                    and any(
                        _attempt_is_publishable(
                            attempts.get(attempt_id, {}),
                            provider_results.get(attempt_id),
                        )
                        for attempt_id in task.get("attempt_ids", [])
                    )
                    for task in tasks
                )
                if accepted:
                    evaluations.append(PrerequisiteEvaluation(prerequisite, "SATISFIED"))
                elif any(task.get("task_definition_id") == required_id and _state(task) in {"PENDING", "RUNNING"} for task in tasks):
                    evaluations.append(PrerequisiteEvaluation(prerequisite, "WAITING", "required task has not completed"))
                else:
                    evaluations.append(PrerequisiteEvaluation(prerequisite, "UNSATISFIED", "required task has no accepted attempt"))
            elif kind == "resource":
                resources = self._identity_records(bundle, "resources")
                resource_id = prerequisite.get("resource_id")
                found = any(
                    (
                        item.get("resource_id") == resource_id
                        and item.get("resource_type") == prerequisite.get("resource_type")
                    )
                    if resource_id
                    else item.get("resource_type") == prerequisite.get("resource_type")
                    for item in resources
                )
                evaluations.append(PrerequisiteEvaluation(prerequisite, "SATISFIED" if found else "UNSATISFIED", "resource is unavailable" if not found else ""))
            elif kind == "capability":
                capabilities = set(bundle.get("capabilities", ()))
                if provider_spec is not None:
                    capabilities.update(provider_spec.capabilities)
                evaluations.append(PrerequisiteEvaluation(
                    prerequisite,
                    "SATISFIED" if prerequisite.get("capability") in capabilities else "UNSATISFIED",
                    "capability is not declared" if prerequisite.get("capability") not in capabilities else "",
                ))
            else:
                evaluations.append(PrerequisiteEvaluation(prerequisite, "INVALID", "unsupported prerequisite kind"))
        return tuple(evaluations)

    def run(self, request: Mapping[str, Any], bundle: Mapping[str, Any] | None = None, **kwargs: Any) -> SchedulerResult:
        """Schedule all request task definitions and return immutable-history-shaped state."""

        if "bundle_state" in kwargs:
            if bundle is not None:
                raise TypeError("pass only one of bundle and bundle_state")
            bundle = kwargs.pop("bundle_state")
        if kwargs:
            raise TypeError(f"unexpected scheduler arguments: {sorted(kwargs)}")
        request_value = deepcopy(dict(request)) if isinstance(request, Mapping) else None
        if request_value is None:
            raise SchedulerValidationError("request must be a mapping")
        self._validate_request(request_value)
        state = deepcopy(dict(bundle or {}))
        state.setdefault("request", request_value)
        state.setdefault("tasks", [])
        state.setdefault("attempts", [])
        state.setdefault("provider_results", [])
        state.setdefault("errors", [])
        state.setdefault("warnings", [])
        state["request"] = request_value
        provider_results_by_attempt = {
            item.get("attempt_id"): item
            for item in self._records(state, "provider_results")
            if isinstance(item, Mapping)
        }
        budget = self._budget(request_value)
        ledger = ResourceLedger(budget.limits)
        definitions = sorted(request_value.get("task_definitions", ()), key=lambda item: item["task_definition_id"])
        existing_task_ids = {
            item.get("task_id") for item in self._records(state, "tasks") if isinstance(item, Mapping)
        }
        runs = self._build_tasks(request_value, state, definitions)
        new_task_count = sum(run.task["task_id"] not in existing_task_ids for run in runs.values())
        if budget.used_tasks + new_task_count > budget.max_tasks:
            raise SchedulerBudgetError("max_tasks budget exhausted before dispatch")
        pending = {
            task_id
            for task_id, run in runs.items()
            if self._requires_dispatch_preflight(run)
            or not (
                _state(run.task) in SUCCESS_STATES
                and any(
                    _attempt_is_publishable(attempt, provider_results_by_attempt.get(attempt.get("attempt_id")))
                    for attempt in self._records(state, "attempts")
                    if attempt.get("attempt_id") in run.task.get("attempt_ids", [])
                )
            )
        }
        produced_attempts: list[dict[str, Any]] = []
        produced_results: list[dict[str, Any]] = []
        produced_errors: list[dict[str, Any]] = []
        produced_warnings: list[dict[str, Any]] = []
        exhausted: set[str] = set()
        started = self.monotonic()
        deadline = started + budget.limits.max_collection_duration_seconds
        state["tasks"] = self._merge_records(state.get("tasks", []), [run.task for run in runs.values()], "task_id")
        executor = ThreadPoolExecutor(max_workers=budget.limits.max_parallelism, thread_name_prefix="evidence-collector")
        try:
            while pending:
                ready: list[str] = []
                waiting: list[str] = []
                for task_id in sorted(pending):
                    run = runs[task_id]
                    spec, evaluations, invalid = self._readiness(run, state, request_value)
                    if invalid:
                        self._finish_task(run, "BLOCKED")
                        code = (
                            "INVALID_REQUEST"
                            if spec is None or "provider_version" in invalid or "task history" in invalid
                            else "PREREQUISITE_UNSATISFIED"
                        )
                        error = self._error(code, invalid, task_id=task_id, retryable=False)
                        state["errors"].append(error)
                        produced_errors.append(error)
                        pending.remove(task_id)
                        state["tasks"] = self._merge_records(state["tasks"], [run.task], "task_id")
                    elif all(item.satisfied for item in evaluations):
                        ready.append(task_id)
                    elif any(item.status == "WAITING" for item in evaluations):
                        waiting.append(task_id)
                    else:
                        self._finish_task(run, "BLOCKED")
                        error = self._error("PREREQUISITE_UNSATISFIED", "typed prerequisite is not satisfied", task_id=task_id, retryable=False)
                        state["errors"].append(error)
                        produced_errors.append(error)
                        pending.remove(task_id)
                        state["tasks"] = self._merge_records(state["tasks"], [run.task], "task_id")

                if ready:
                    futures: list[tuple[str, Future[dict[str, Any]], dict[str, Any], ProviderWorkPackage, ProviderSpec]] = []
                    for task_id in ready:
                        run = runs[task_id]
                        try:
                            package, spec, attempt = self._prepare_attempt(run, request_value, budget)
                        except (ValueError, TypeError, KeyError, SchedulerError) as exc:
                            self._finish_task(run, "BLOCKED")
                            error = self._error("INVALID_REQUEST", str(exc), task_id=task_id, retryable=False)
                            state["errors"].append(error)
                            produced_errors.append(error)
                            pending.remove(task_id)
                            continue
                        future = executor.submit(self._execute_attempt, package, spec, attempt, ledger)
                        futures.append((task_id, future, attempt, package, spec))
                        run.task["state"] = "RUNNING"
                    for task_id, future, attempt, package, spec in futures:
                        run = runs[task_id]
                        remaining = deadline - self.monotonic()
                        if remaining <= 0:
                            exhausted.add("max_collection_duration_seconds")
                            result = self._timeout_result(package, spec, "collection duration budget exceeded")
                            final_attempt = self._complete_attempt(run, attempt, result, "TIMEOUT", "REJECTED")
                        else:
                            try:
                                result = future.result(timeout=min(package.timeout_seconds, remaining))
                                if self.monotonic() >= deadline:
                                    exhausted.add("max_collection_duration_seconds")
                                    result = self._timeout_result(package, spec, "collection duration deadline exceeded")
                                    final_attempt = self._complete_attempt(run, attempt, result, "TIMEOUT", "REJECTED")
                                else:
                                    final_state = str(result.get("status", "FAILED")).upper()
                                    if final_state not in SUCCESS_STATES | REJECTED_STATES:
                                        final_state = "FAILED"
                                    publication = "ACCEPTED" if final_state in SUCCESS_STATES else "REJECTED"
                                    final_attempt = self._complete_attempt(run, attempt, result, final_state, publication)
                            except FutureTimeout:
                                deadline_expired = self.monotonic() >= deadline
                                if deadline_expired:
                                    exhausted.add("max_collection_duration_seconds")
                                result = self._timeout_result(
                                    package,
                                    spec,
                                    "collection duration deadline exceeded" if deadline_expired else "provider timeout ceiling exceeded",
                                )
                                final_attempt = self._complete_attempt(run, attempt, result, "TIMEOUT", "REJECTED")
                            except Exception as exc:  # provider failure is recorded, never silently swallowed
                                if self.monotonic() >= deadline:
                                    exhausted.add("max_collection_duration_seconds")
                                    result = self._timeout_result(package, spec, "collection duration deadline exceeded")
                                    final_attempt = self._complete_attempt(run, attempt, result, "TIMEOUT", "REJECTED")
                                else:
                                    result = self._failure_result(package, spec, "PROVIDER_FAILED", str(exc))
                                    final_attempt = self._complete_attempt(run, attempt, result, "FAILED", "REJECTED")
                        run.last_result = result
                        produced_attempts.append(final_attempt)
                        produced_results.append(result)
                        state["attempts"].append(final_attempt)
                        state["provider_results"].append(result)
                        state["errors"].extend(result.get("errors", []))
                        state["warnings"].extend(result.get("warnings", []))
                        produced_errors.extend(result.get("errors", []))
                        produced_warnings.extend(result.get("warnings", []))
                        if final_attempt["fact_publication"] == "ACCEPTED":
                            self._publish_result(state, result)
                            self._finish_task(run, str(result["status"]).upper())
                            pending.remove(task_id)
                        elif self._should_retry(run, result, request_value, spec):
                            run.retry_count += 1
                        else:
                            if self._request_retry_budget_exhausted(run, result, request_value, spec):
                                exhausted.add("max_retries_per_task")
                            self._finish_task(run, str(result.get("status", "FAILED")).upper())
                            pending.remove(task_id)
                        state["tasks"] = self._merge_records(state["tasks"], [run.task], "task_id")
                elif waiting:
                    # A cycle or an unresolved dependency cannot become ready.
                    for task_id in sorted(waiting):
                        run = runs[task_id]
                        self._finish_task(run, "BLOCKED")
                        error = self._error("PREREQUISITE_UNSATISFIED", "task prerequisites remain unresolved", task_id=task_id, retryable=False)
                        state["errors"].append(error)
                        produced_errors.append(error)
                        pending.remove(task_id)
                        state["tasks"] = self._merge_records(state["tasks"], [run.task], "task_id")
                else:
                    break
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

        all_tasks = [run.task for run in runs.values()]
        state["tasks"] = self._merge_records(state.get("tasks", []), all_tasks, "task_id")
        exhausted.update(ledger.exhausted_limits)
        usage = ledger.usage
        request_value["limits"] = dict(
            request_value.get("limits", {}),
            used_tasks=budget.used_tasks + new_task_count,
            **{f"used_{name}": value for name, value in usage.items()},
        )
        state["request"] = request_value
        if exhausted:
            current_limits = dict(request_value.get("limits", {}))
            current_limits["exhausted_limits"] = sorted(set(current_limits.get("exhausted_limits", ())) | exhausted)
            request_value["limits"] = current_limits
            state["request"] = request_value
        self._persist(state, all_tasks, produced_attempts)
        return SchedulerResult(
            bundle=state,
            tasks=tuple(deepcopy(item) for item in all_tasks),
            attempts=tuple(deepcopy(item) for item in produced_attempts),
            provider_results=tuple(deepcopy(item) for item in produced_results),
            errors=tuple(deepcopy(item) for item in produced_errors),
            warnings=tuple(deepcopy(item) for item in produced_warnings),
            exhausted_limits=tuple(sorted(exhausted)),
        )

    schedule = run

    def _validate_request(self, request: Mapping[str, Any]) -> None:
        validate_uuid_v4(request.get("request_id"), field="request_id")
        if request.get("read_only") is not True:
            raise SchedulerValidationError("request must be read-only")
        definitions = request.get("task_definitions", ())
        if not isinstance(definitions, list):
            raise SchedulerValidationError("task_definitions must be a list")
        seen: set[str] = set()
        for definition in definitions:
            if not isinstance(definition, Mapping):
                raise SchedulerValidationError("task definition must be a mapping")
            task_definition_id = definition.get("task_definition_id")
            validate_uuid_v4(task_definition_id, field="task_definition_id")
            if task_definition_id in seen:
                raise SchedulerValidationError("duplicate task_definition_id")
            seen.add(task_definition_id)
            if definition.get("read_only") is not True:
                raise SchedulerValidationError("task definitions must be read-only")

    def _budget(self, request: Mapping[str, Any]) -> _Budget:
        raw = request.get("limits", {})
        if not isinstance(raw, Mapping):
            raise SchedulerValidationError("limits must be a mapping")
        try:
            limits = ResourceLimits.from_mapping(raw)
        except (TypeError, ValueError) as exc:
            raise SchedulerBudgetError(str(exc)) from exc
        max_tasks = raw.get("max_tasks", len(request.get("task_definitions", ())))
        used_tasks = raw.get("used_tasks", 0)
        if not isinstance(max_tasks, int) or max_tasks < 1 or not isinstance(used_tasks, int) or used_tasks < 0:
            raise SchedulerBudgetError("max_tasks and used_tasks must be valid integers")
        if used_tasks > max_tasks:
            raise SchedulerBudgetError("used_tasks exceeds max_tasks")
        return _Budget(limits, max_tasks, used_tasks)

    def _build_tasks(self, request: Mapping[str, Any], state: dict[str, Any], definitions: list[Mapping[str, Any]]) -> dict[str, _TaskRun]:
        existing = {item.get("task_definition_id"): item for item in self._records(state, "tasks") if isinstance(item, Mapping)}
        runs: dict[str, _TaskRun] = {}
        history = {
            item.get("attempt_id"): deepcopy(dict(item))
            for item in self._records(state, "attempts")
            if isinstance(item, Mapping)
        }
        target = request.get("target", {})
        for definition in definitions:
            existing_task = existing.get(definition["task_definition_id"])
            preflight_error = None
            if existing_task is not None and (
                existing_task.get("request_id") != request["request_id"]
                or not self._same_target(existing_task.get("target"), target)
            ):
                preflight_error = "task history belongs to another request or target"
                existing_task = None
            task = deepcopy(existing_task)
            if task is None:
                task_id = self.id_factory()
                validate_uuid_v4(task_id, field="task_id")
                target_id = target.get("identity_id") if isinstance(target, Mapping) else None
                task = {
                    "task_id": task_id,
                    "request_id": request["request_id"],
                    "task_definition_id": definition["task_definition_id"],
                    "target": deepcopy(target),
                    "state": "PENDING",
                    "prerequisites": deepcopy(list(request.get("constraints", ())) + list(definition.get("prerequisites", ()))),
                    "attempt_ids": [],
                    "deduplication_key": deterministic_hash_key(
                        {"definition": definition["task_definition_id"], "request": request["request_id"], "target": target_id},
                        key_type="task",
                    ),
                }
            else:
                task.setdefault("attempt_ids", [])
                task.setdefault("prerequisites", deepcopy(list(definition.get("prerequisites", ()))))
            runs[task["task_id"]] = _TaskRun(
                definition=definition,
                task=task,
                attempts=[history[item] for item in task.get("attempt_ids", ()) if item in history],
                preflight_error=preflight_error,
            )
        return runs

    def _readiness(self, run: _TaskRun, state: Mapping[str, Any], request: Mapping[str, Any]) -> tuple[ProviderSpec | None, tuple[PrerequisiteEvaluation, ...], str | None]:
        if run.preflight_error:
            return None, (), run.preflight_error
        try:
            spec = self.provider_registry.get(run.definition["provider_id"])
        except LookupError as exc:
            return None, (), f"provider is not in the static registry: {exc}"
        requested_version = run.definition.get("provider_version")
        if requested_version is not None and requested_version != spec.provider_version:
            return spec, (), (
                f"requested provider_version {requested_version!r} does not match "
                f"static provider version {spec.provider_version!r}"
            )
        prerequisites = list(run.task.get("prerequisites", ()))
        evaluations = self.evaluate_prerequisites(prerequisites, state, task_definition_id=run.definition["task_definition_id"], provider_spec=spec)
        invalid = next((item.reason for item in evaluations if item.status == "INVALID"), None)
        return spec, evaluations, invalid

    def _requires_dispatch_preflight(self, run: _TaskRun) -> bool:
        """Keep invalid bindings in the work set so they are reported, not replayed."""
        if run.preflight_error:
            return True
        requested_version = run.definition.get("provider_version")
        if requested_version is None:
            return False
        try:
            spec = self.provider_registry.get(run.definition["provider_id"])
        except LookupError:
            return True
        return requested_version != spec.provider_version

    def _prepare_attempt(self, run: _TaskRun, request: Mapping[str, Any], budget: _Budget) -> tuple[ProviderWorkPackage, ProviderSpec, dict[str, Any]]:
        definition = run.definition
        spec = self.provider_registry.get(definition["provider_id"])
        timeout = min(int(definition.get("timeout_seconds", spec.timeout_seconds)), budget.limits.max_provider_timeout_seconds, spec.timeout_seconds)
        if timeout < 1:
            raise SchedulerValidationError("effective provider timeout must be positive")
        requested_retries = int(definition.get("retry_policy", {}).get("max_attempts", 1)) - 1
        max_retries = min(max(0, requested_retries), budget.limits.max_retries_per_task, max(0, spec.retry_policy.max_attempts - 1))
        retryable_codes = definition.get("retry_policy", {}).get("retryable_error_codes", RETRYABLE_DEFAULT)
        retry_policy = RetryPolicy(max_attempts=max_retries + 1, retryable_error_codes=tuple(sorted(retryable_codes)))
        attempt = {
            "attempt_id": self.id_factory(),
            "task_id": run.task["task_id"],
            "ordinal": len(run.attempts) + 1,
            "started_at": _timestamp(self.clock),
            "state": "RUNNING",
            "fact_publication": "REJECTED",
            "published": False,
        }
        validate_uuid_v4(attempt["attempt_id"], field="attempt_id")
        package = ProviderWorkPackage(
            request_id=request["request_id"],
            task_id=run.task["task_id"],
            attempt_id=attempt["attempt_id"],
            provider_id=definition["provider_id"],
            inputs=deepcopy(definition.get("inputs", request.get("inputs", {}))),
            requested_predicates=tuple(definition.get("requested_predicates", request.get("requested_predicates", ()))),
            prerequisites=tuple(run.task.get("prerequisites", ())),
            allowed_operations=spec.allowed_operations,
            limits=budget.limits,
            timeout_seconds=timeout,
            retry_policy=retry_policy,
        )
        self.provider_registry.require_work_package(package)
        run.attempts.append(attempt)
        run.task["attempt_ids"].append(attempt["attempt_id"])
        return package, spec, attempt

    def _execute_attempt(
        self,
        package: ProviderWorkPackage,
        spec: ProviderSpec,
        attempt: Mapping[str, Any],
        ledger: ResourceLedger,
    ) -> dict[str, Any]:
        context = ProviderContext(
            self.identity_registry,
            self.evidence_store,
            allowed_operations=package.allowed_operations,
            limits=package.limits,
            ledger=ledger,
        )
        # Normalization needs a provisional publishable lifecycle for PARTIAL output.
        provisional = dict(attempt, state="PARTIAL", fact_publication="ACCEPTED")
        return run_provider(spec, context, package, attempt=provisional)

    def _complete_attempt(self, run: _TaskRun, attempt: dict[str, Any], result: Mapping[str, Any], state: str, publication: str) -> dict[str, Any]:
        completed = deepcopy(attempt)
        completed["state"] = state
        completed["completed_at"] = _timestamp(self.clock)
        completed["fact_publication"] = publication
        completed["published"] = publication == "ACCEPTED"
        if result.get("provider_result_id"):
            completed["provider_result_id"] = result["provider_result_id"]
        if result.get("error_ids"):
            completed["error_ids"] = list(result["error_ids"])
        if result.get("warning_ids"):
            completed["warning_ids"] = list(result["warning_ids"])
        return completed

    def _finish_task(self, run: _TaskRun, state: str) -> None:
        run.task["state"] = state if state in SUCCESS_STATES | REJECTED_STATES else "FAILED"

    def _should_retry(self, run: _TaskRun, result: Mapping[str, Any], request: Mapping[str, Any], spec: ProviderSpec) -> bool:
        policy = run.definition.get("retry_policy", {})
        requested_max = int(policy.get("max_attempts", 1)) - 1
        request_max = int(request.get("limits", {}).get("max_retries_per_task", 0))
        provider_max = max(0, spec.retry_policy.max_attempts - 1)
        if run.retry_count >= min(max(0, requested_max), request_max, provider_max):
            return False
        codes = {str(item.get("code", "")).upper() for item in result.get("errors", [])}
        if not codes:
            codes = {str(result.get("status", "")).upper()}
        retryable = set(policy.get("retryable_error_codes", RETRYABLE_DEFAULT))
        return bool(codes & retryable)

    def _request_retry_budget_exhausted(self, run: _TaskRun, result: Mapping[str, Any], request: Mapping[str, Any], spec: ProviderSpec) -> bool:
        policy = run.definition.get("retry_policy", {})
        requested_max = max(0, int(policy.get("max_attempts", 1)) - 1)
        request_max = int(request.get("limits", {}).get("max_retries_per_task", 0))
        provider_max = max(0, spec.retry_policy.max_attempts - 1)
        if request_max > min(requested_max, provider_max) or run.retry_count < request_max:
            return False
        codes = {str(item.get("code", "")).upper() for item in result.get("errors", [])}
        if not codes:
            codes = {str(result.get("status", "")).upper()}
        return bool(codes & set(policy.get("retryable_error_codes", RETRYABLE_DEFAULT)))

    def _publish_result(self, state: dict[str, Any], result: Mapping[str, Any]) -> None:
        output = result.get("output")
        if not isinstance(output, Mapping) or output.get("output_type") != "fact_registry":
            return
        registry = output.get("registry")
        if not isinstance(registry, Mapping) or not isinstance(registry.get("facts"), list):
            return
        target = state.setdefault("fact_registry", {"facts": [], "relations": []})
        facts = target.setdefault("facts", [])
        known = {item.get("fact_id") for item in facts if isinstance(item, Mapping)}
        for fact in registry["facts"]:
            if isinstance(fact, Mapping) and fact.get("fact_id") not in known:
                facts.append(deepcopy(dict(fact)))
                known.add(fact.get("fact_id"))
        if "predicate_registry" in registry and "predicate_registry" not in target:
            target["predicate_registry"] = deepcopy(registry["predicate_registry"])

    def _timeout_result(self, package: ProviderWorkPackage, spec: ProviderSpec, message: str) -> dict[str, Any]:
        return self._failure_result(package, spec, "TIMEOUT", message, status="TIMEOUT")

    def _failure_result(self, package: ProviderWorkPackage, spec: ProviderSpec, code: str, message: str, *, status: str = "FAILED") -> dict[str, Any]:
        error_id = self.id_factory()
        provider_result_id = self.id_factory()
        error = self._error(code, message, task_id=package.task_id, provider_name=spec.provider_id, retryable=code in RETRYABLE_DEFAULT, error_id=error_id)
        return {
            "provider_result_id": provider_result_id,
            "task_id": package.task_id,
            "attempt_id": package.attempt_id,
            "provider_name": spec.provider_id,
            "provider_version": spec.provider_version,
            "status": status,
            "output": {"output_type": "observation_batch", "observations": []},
            "raw_snapshot_ids": [],
            "errors": [error],
            "warnings": [],
            "error_ids": [error_id],
            "warning_ids": [],
            "elapsed_seconds": 0.0,
        }

    def _error(self, code: str, message: str, *, task_id: str | None = None, provider_name: str | None = None, retryable: bool = False, error_id: str | None = None) -> dict[str, Any]:
        value: dict[str, Any] = {
            "error_id": error_id or self.id_factory(),
            "code": code,
            "message": message or code,
            "severity": "error",
            "occurred_at": _timestamp(self.clock),
            "retryable": retryable,
        }
        if task_id is not None:
            value["task_id"] = task_id
        if provider_name is not None:
            value["provider_name"] = provider_name
        return value

    def _persist(self, state: Mapping[str, Any], tasks: list[Mapping[str, Any]], attempts: list[Mapping[str, Any]]) -> None:
        put_task = getattr(self.evidence_store, "put_task", None)
        put_attempt = getattr(self.evidence_store, "put_attempt", None)
        if not callable(put_task) or not callable(put_attempt):
            return
        for task in tasks:
            put_task(task)
        for attempt in attempts:
            put_attempt(attempt)

    @staticmethod
    def _records(value: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
        records = value.get(key, []) if isinstance(value, Mapping) else []
        return records if isinstance(records, list) else []

    def _identity_records(self, bundle: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
        identities = bundle.get("identities", {})
        if isinstance(identities, Mapping) and isinstance(identities.get(key), list):
            return identities[key]
        records = getattr(self.identity_registry, "records", lambda: {})()
        return records.get(key, []) if isinstance(records, Mapping) and isinstance(records.get(key), list) else []

    @staticmethod
    def _merge_records(existing: list[Mapping[str, Any]], current: list[Mapping[str, Any]], key: str) -> list[dict[str, Any]]:
        merged = {item.get(key): deepcopy(dict(item)) for item in existing if isinstance(item, Mapping) and item.get(key)}
        for item in current:
            merged[item[key]] = deepcopy(item)
        return [merged[item_id] for item_id in sorted(merged)]

    @staticmethod
    def _same_target(left: Any, right: Any) -> bool:
        if not isinstance(left, Mapping) or not isinstance(right, Mapping):
            return left == right
        return (
            left.get("identity_kind") == right.get("identity_kind")
            and left.get("identity_id") == right.get("identity_id")
        )

    @staticmethod
    def _verification_matches(fact: Mapping[str, Any], prerequisite: Mapping[str, Any]) -> bool:
        required = prerequisite.get("required_verification", {})
        verification = fact.get("verification", {})
        return all(verification.get(name) == value for name, value in required.items())


__all__ = [
    "PrerequisiteEvaluation",
    "Scheduler",
    "SchedulerBudgetError",
    "SchedulerError",
    "SchedulerResult",
    "SchedulerValidationError",
]
