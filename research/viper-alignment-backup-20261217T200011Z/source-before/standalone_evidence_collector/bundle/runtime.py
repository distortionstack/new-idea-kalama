"""Read-only runtime helpers for assembled EvidenceBundle values."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from standalone_evidence_collector.serialization import serialize_bundle

from .assembler import (
    EvidenceBundleAssembler,
    _attempt_is_publishable,
)


@dataclass(frozen=True)
class PrerequisiteResult:
    prerequisite: Mapping[str, Any]
    status: str
    reason: str = ""

    @property
    def satisfied(self) -> bool:
        return self.status == "SATISFIED"


def publishable_attempts(bundle: Mapping[str, Any]) -> tuple[Mapping[str, Any], ...]:
    attempts = bundle.get("attempts", ())
    results = {
        item.get("attempt_id"): item
        for item in bundle.get("provider_results", ())
        if isinstance(item, Mapping)
    }
    return tuple(
        item for item in attempts if isinstance(item, Mapping) and _attempt_is_publishable(item, results.get(item.get("attempt_id")))
    )


def evidence_groups(bundle: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
    """Compute provenance groups without adding non-v1 fields to the bundle."""

    groups: dict[tuple[Any, ...], dict[str, Any]] = {}
    references = {
        item.get("evidence_reference_id"): item
        for item in bundle.get("evidence_references", ())
        if isinstance(item, Mapping)
    }
    for observation in bundle.get("observations", ()):
        if not isinstance(observation, Mapping):
            continue
        ids = observation.get("evidence_references", ())
        for reference_id in ids:
            reference = references.get(reference_id, {})
            key = tuple(reference.get(name) for name in (
                "source_identity_id", "acquisition_event_id", "snapshot_identity_id", "content_identity_id",
            ))
            group = groups.setdefault(key, {
                "group_id": _group_id(key),
                "source_identity_id": key[0],
                "acquisition_event_id": key[1],
                "snapshot_identity_id": key[2],
                "content_identity_id": key[3],
                "evidence_reference_ids": [],
                "observation_ids": [],
                "fact_ids": [],
            })
            if reference_id not in group["evidence_reference_ids"]:
                group["evidence_reference_ids"].append(reference_id)
            if observation.get("observation_id") not in group["observation_ids"]:
                group["observation_ids"].append(observation.get("observation_id"))
    for fact in bundle.get("fact_registry", {}).get("facts", ()):
        if not isinstance(fact, Mapping):
            continue
        for reference_id in fact.get("evidence_reference_ids", ()):
            reference = references.get(reference_id, {})
            key = tuple(reference.get(name) for name in (
                "source_identity_id", "acquisition_event_id", "snapshot_identity_id", "content_identity_id",
            ))
            group = groups.setdefault(key, {
                "group_id": _group_id(key),
                "source_identity_id": key[0],
                "acquisition_event_id": key[1],
                "snapshot_identity_id": key[2],
                "content_identity_id": key[3],
                "evidence_reference_ids": [],
                "observation_ids": [],
                "fact_ids": [],
            })
            if reference_id not in group["evidence_reference_ids"]:
                group["evidence_reference_ids"].append(reference_id)
            if fact.get("fact_id") not in group["fact_ids"]:
                group["fact_ids"].append(fact.get("fact_id"))
    return tuple(sorted(groups.values(), key=lambda item: item["group_id"]))


def _group_id(key: tuple[Any, ...]) -> str:
    import hashlib
    from standalone_evidence_collector.serialization import canonical_bytes

    return "evidence-group:sha256:" + hashlib.sha256(canonical_bytes(list(key))).hexdigest()


def evaluate_prerequisites(bundle: Mapping[str, Any], prerequisites: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...]) -> tuple[PrerequisiteResult, ...]:
    """Evaluate each typed prerequisite independently against published facts."""

    identities = bundle.get("identities", {})
    subjects = {
        item.get("subject_id"): item
        for item in identities.get("subjects", ())
        if isinstance(item, Mapping)
    }
    resources = {
        item.get("resource_id"): item
        for item in identities.get("resources", ())
        if isinstance(item, Mapping)
    }
    attempts = {item.get("attempt_id"): item for item in publishable_attempts(bundle)}
    facts = [
        item for item in bundle.get("fact_registry", {}).get("facts", ())
        if isinstance(item, Mapping) and item.get("origin_attempt_id") in attempts
    ]
    task_definitions = {
        item.get("task_definition_id")
        for item in bundle.get("request", {}).get("task_definitions", ())
        if isinstance(item, Mapping)
    }
    capabilities = set(bundle.get("capabilities", ()))
    results: list[PrerequisiteResult] = []
    for prerequisite in prerequisites:
        if not isinstance(prerequisite, Mapping):
            results.append(PrerequisiteResult({}, "INVALID", "prerequisite must be a mapping"))
            continue
        kind = prerequisite.get("kind")
        if kind == "predicate":
            matches = []
            for fact in facts:
                subject = fact.get("subject", {}) if isinstance(fact.get("subject"), Mapping) else {}
                subject_record = subjects.get(subject.get("identity_id"), {})
                if fact.get("predicate") != prerequisite.get("predicate"):
                    continue
                if prerequisite.get("subject_kind") and str(subject_record.get("subject_kind", "")).upper() != str(prerequisite["subject_kind"]).upper():
                    continue
                matches.append(fact)
            if any(_satisfies(fact, prerequisite) for fact in matches):
                results.append(PrerequisiteResult(prerequisite, "SATISFIED"))
            else:
                results.append(PrerequisiteResult(prerequisite, "UNSATISFIED", "no independently publishable fact satisfies predicate"))
        elif kind == "task":
            required = prerequisite.get("task_definition_id")
            if required not in task_definitions:
                results.append(PrerequisiteResult(prerequisite, "INVALID", "task prerequisite does not resolve"))
            else:
                accepted_task = any(
                    task.get("task_definition_id") == required
                    and any(attempt.get("attempt_id") in attempts for attempt in bundle.get("attempts", ()) if isinstance(attempt, Mapping))
                    for task in bundle.get("tasks", ()) if isinstance(task, Mapping)
                )
                results.append(PrerequisiteResult(prerequisite, "SATISFIED" if accepted_task else "UNSATISFIED"))
        elif kind == "resource":
            found = any(
                item.get("resource_type") == prerequisite.get("resource_type")
                and (not prerequisite.get("resource_id") or item.get("resource_id") == prerequisite.get("resource_id"))
                for item in resources.values()
            )
            results.append(PrerequisiteResult(prerequisite, "SATISFIED" if found else "UNSATISFIED"))
        elif kind == "capability":
            results.append(PrerequisiteResult(prerequisite, "SATISFIED" if prerequisite.get("capability") in capabilities else "UNSATISFIED"))
        else:
            results.append(PrerequisiteResult(prerequisite, "INVALID", "unsupported prerequisite kind"))
    return tuple(results)


def _satisfies(fact: Mapping[str, Any], prerequisite: Mapping[str, Any]) -> bool:
    operator = prerequisite.get("operator")
    actual = fact.get("value")
    expected = prerequisite.get("expected")
    if operator == "exists":
        return True
    if operator == "equals":
        return actual == expected
    if operator == "not_equals":
        return actual != expected
    actual_value = actual.get("value") if isinstance(actual, Mapping) else None
    expected_value = expected.get("value") if isinstance(expected, Mapping) else None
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


class EvidenceBundleRuntime:
    """Small read-only façade around bundle publication and serialization."""

    def __init__(self, assembler: EvidenceBundleAssembler | None = None) -> None:
        self.assembler = assembler or EvidenceBundleAssembler()

    def assemble(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return self.assembler.assemble(*args, **kwargs)

    @staticmethod
    def publishable_attempts(bundle: Mapping[str, Any]) -> tuple[Mapping[str, Any], ...]:
        return publishable_attempts(bundle)

    @staticmethod
    def evidence_groups(bundle: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
        return evidence_groups(bundle)

    @staticmethod
    def evaluate_prerequisites(bundle: Mapping[str, Any], prerequisites: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...]) -> tuple[PrerequisiteResult, ...]:
        return evaluate_prerequisites(bundle, prerequisites)

    @staticmethod
    def serialize(bundle: Mapping[str, Any]) -> bytes:
        return serialize_bundle(bundle)


BundleRuntime = EvidenceBundleRuntime


__all__ = [
    "EvidenceBundleRuntime",
    "PrerequisiteResult",
    "evaluate_prerequisites",
    "evidence_groups",
    "publishable_attempts",
    "BundleRuntime",
]
