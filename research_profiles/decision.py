"""Small result contract for system-selected research profiles."""

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class DecisionAlternative:
    research_strategy_id: str
    execution_mechanism_id: str | None
    reason: str
    evidence_references: tuple[str, ...]
    applied_rule_id: str


@dataclass(frozen=True)
class DecisionResult:
    profile_id: str
    profile_version: str
    research_strategy_id: str | None
    execution_mechanism_id: str | None
    status: str
    reason: str
    evidence_references: tuple[str, ...] = ()
    missing_requirements: tuple[str, ...] = ()
    applied_rule_ids: tuple[str, ...] = ()
    alternatives: tuple[DecisionAlternative, ...] = ()

    def to_dict(self) -> dict:
        return asdict(self)


def conflict_references(linked: Mapping[tuple[str, Any], list[tuple[Any, tuple[str, ...]]]], names: tuple[str, ...] | set[str]) -> tuple[str, ...]:
    refs: set[str] = set()
    for name in names:
        for (predicate, _), entries in linked.items():
            if predicate != name or len({repr(value) for value, _ in entries}) < 2:
                continue
            refs.update(ref for _, record_refs in entries for ref in record_refs)
    return tuple(sorted(refs))
