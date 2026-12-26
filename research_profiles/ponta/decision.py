"""Deterministic Ponta candidate assessment (limited, SA-approved scope)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from research_profiles.decision import DecisionAlternative, DecisionResult, conflict_references
from research_profiles.viper.decision import _first, _records, _refs
from standalone_patch_assist.assembler.core import _resolve_proposal_subject
from standalone_patch_assist.assembler.resolution import component_identity_groups, resolve_evidence

PROFILE_VERSION = "1.0.0"
_DECISION_PREDICATES = {
    "vulnerability.id", "component.name", "component.purl", "component.version", "package.installed_version",
    "source.path", "dependency.graph", "dependency.version", "dependency.constraint",
    "vulnerability.fixed_version",
}


def _has(found: Mapping[str, list[tuple[Any, tuple[str, ...]]]], *names: str) -> bool:
    return all(_first(found, name) not in (None, "", "UNKNOWN") for name in names)


def _alt(strategy: str, mechanism: str | None, reason: str, refs: tuple[str, ...], rule: str) -> DecisionAlternative:
    return DecisionAlternative(strategy, None, reason, refs, rule)


def decide(evidence_bundle: Mapping[str, Any], controls: Mapping[str, Any], *, authority=None) -> DecisionResult:
    """Assess dependency-update candidates without inventing ranking/reachability."""
    if not isinstance(evidence_bundle, Mapping) or not isinstance(controls, Mapping):
        raise TypeError("evidence_bundle and controls must be mappings")
    subjects = {item["subject_id"]: item for item in evidence_bundle.get("identities", {}).get("subjects", ())}
    observations = []
    for record in evidence_bundle.get("observations", ()):
        if (isinstance(record, Mapping) and isinstance(record.get("subject_proposal"), Mapping)
                and record["subject_proposal"].get("subject_kind") in {"component", "component_instance"}):
            resolved = _resolve_proposal_subject(record["subject_proposal"], subjects)
            record = {**record, "subject_ref": resolved if resolved is not None else ("unresolved", record.get("observation_id"))}
            record.pop("subject_proposal")
        observations.append(record)
    found, conflicting, conflict_refs, linked = _records({**evidence_bundle, "observations": observations})
    conflict_refs = tuple(sorted(set(conflict_refs) | set(conflict_references(linked, _DECISION_PREDICATES))))
    conflicting = bool(conflict_refs)
    refs = _refs(found, "vulnerability.id", "component.name", "component.purl", "component.version", "package.installed_version", "source.path", "dependency.graph", "vulnerability.fixed_version", "dependency.version", "dependency.constraint")
    if conflicting:
        return DecisionResult("ponta", PROFILE_VERSION, None, None, "CONFLICTING_EVIDENCE",
                              "Scoped evidence conflicts; candidate suitability remains unresolved.", conflict_refs,
                              applied_rule_ids=("PONTA-CANDIDATE-01",))

    missing = [name for name in ("vulnerability.id", "component.name") if not _has(found, name)]
    if missing:
        return DecisionResult("ponta", PROFILE_VERSION, None, None, "INSUFFICIENT_EVIDENCE",
                              "Target vulnerability and component identity are required for candidate assessment.", refs,
                              tuple(missing), ("PONTA-CANDIDATE-01",))

    view = resolve_evidence(evidence_bundle, authority=authority)
    eligible: dict[str, set[str]] = {}
    controlled: set[str] = set()
    corrected_findings: dict[str, set[str]] = {}
    cves = {str(value) for value, _ in found.get("vulnerability.id", ())}
    if len(cves) != 1:
        return DecisionResult("ponta", PROFILE_VERSION, None, None, "INSUFFICIENT_EVIDENCE",
                              "A single target vulnerability is required.", refs, ("single vulnerability scope",), ("PONTA-CANDIDATE-01",))
    scope = evidence_bundle.get("request", {}).get("scope", {})
    finding_scope = set(scope.get("finding_selectors", ()))
    instance_scope = set(scope.get("component_instance_selectors", ()))
    bindings = [r for r in view.relations("finding.affects")
                if (not finding_scope or r["subject"]["identity_id"] in finding_scope)
                and (not instance_scope or r["object"]["identity_id"] in instance_scope)
                and any(str(value) in cves for value, _ in linked.get(("vulnerability.id", r["subject"]["identity_id"]), ()))
                and linked.get(("component.name", r["object"]["identity_id"]))]
    components = {r["object"]["identity_id"] for r in bindings}
    component_groups = component_identity_groups(evidence_bundle, components)
    findings = {r["subject"]["identity_id"] for r in bindings}
    if len(component_groups) > 1 or (finding_scope and findings != finding_scope) or (instance_scope and components != instance_scope):
        return DecisionResult("ponta", PROFILE_VERSION, None, None, "INSUFFICIENT_EVIDENCE",
                              "The affected component scope is ambiguous or lacks verified binding.", refs,
                              ("unambiguous affected component and finding scope",), ("PONTA-CANDIDATE-01",))
    for affects in bindings:
        finding = affects["subject"]["identity_id"]
        component = affects["object"]["identity_id"]
        if not any(str(value) in cves for value, _ in linked.get(("vulnerability.id", finding), ())) or not linked.get(("component.name", component)):
            continue
        for correction in view.relations("candidate.corrects", object=finding):
            candidate = correction["subject"]["identity_id"]
            for compatible in view.relations("candidate.compatible", subject=candidate, object=component):
                selected = eligible.setdefault(candidate, set())
                corrected_findings.setdefault(candidate, set()).add(finding)
                selected.update(affects["evidence_reference_ids"] + correction["evidence_reference_ids"] + compatible["evidence_reference_ids"])
                selected.update(ref for predicate, subject in (("vulnerability.id", finding), ("component.name", component), ("source.path", component), ("component.purl", component), ("dependency.graph", component)) for _, evidence_refs in linked.get((predicate, subject), ()) for ref in evidence_refs)
                if linked.get(("source.path", component)) and (linked.get(("component.purl", component)) or linked.get(("dependency.graph", component))):
                    controlled.add(candidate)
    correction_candidates = [(candidate, tuple(sorted(refs))) for candidate, refs in sorted(eligible.items())
                             if corrected_findings[candidate] == findings]

    if not correction_candidates:
        return DecisionResult("ponta", PROFILE_VERSION, "UPDATE_SUITABILITY", None, "INSUFFICIENT_EVIDENCE",
                              "Candidate correction and compatibility are not established for the affected dependency context.", refs,
                              ("verified candidate correction and compatibility",), ("PONTA-CANDIDATE-01",))
    if len(correction_candidates) > 1:
        alts = tuple(_alt("UPDATE_SUITABILITY", "DEPENDENCY_CHANGE" if candidate in controlled else None,
                          f"Candidate {candidate} is correction-evidenced and compatibility-evidenced, but selection is not unique.",
                          candidate_refs, "PONTA-CANDIDATE-01")
                     for candidate, candidate_refs in correction_candidates)
        return DecisionResult("ponta", PROFILE_VERSION, "UPDATE_SUITABILITY", None, "MULTIPLE_ALTERNATIVES",
                              "Multiple correction/compatibility-evidenced candidates remain; no ranking/tie-break is approved.",
                              tuple(sorted({ref for alt in alts for ref in alt.evidence_references})),
                              (), ("PONTA-CANDIDATE-01",), alts)

    candidate, selected_refs = correction_candidates[0]
    if candidate not in controlled:
        alt = _alt("UPDATE_SUITABILITY", None,
                   f"Candidate {candidate} is uniquely correction/compatibility-evidenced, but dependency-control evidence is insufficient to establish Ponta update suitability.",
                   selected_refs, "PONTA-CANDIDATE-01")
        return DecisionResult("ponta", PROFILE_VERSION, "UPDATE_SUITABILITY", None, "INSUFFICIENT_EVIDENCE",
                              alt.reason, selected_refs, ("dependency manifest/source control evidence",), ("PONTA-CANDIDATE-01",), (alt,))

    return DecisionResult("ponta", PROFILE_VERSION, "UPDATE_SUITABILITY", None, "SELECTED",
                          f"Candidate {candidate} is uniquely evidenced as corrected and compatibility-supported for dependency remediation (VIPER_EXTENSION selection rule).",
                          selected_refs, (), ("PONTA-CANDIDATE-01",))
