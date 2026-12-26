"""Deterministic Death-Is-Not-The-End applicability assessment (poster-sourced)."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from research_profiles.decision import DecisionAlternative, DecisionResult, conflict_references
from research_profiles.viper.decision import _first, _records, _refs
from standalone_patch_assist.assembler.resolution import resolve_evidence
from standalone_patch_assist.assembler.core import _resolve_proposal_subject

PROFILE_VERSION = "1.0.0"
_DECISION_PREDICATES = {
    "vulnerability.id", "component.name", "component.version", "target.image.reference",
    "target.image.digest", "dockerfile.path", "dependency.graph", "vulnerability.fixed_version",
    "component.location", "package.installed_version", "source.path", "build.command",
}


def _has(found: Mapping[str, list[tuple[Any, tuple[str, ...]]]], *names: str) -> bool:
    return all(_first(found, name) not in (None, "", "UNKNOWN") for name in names)


def _alt(strategy: str, mechanism: str | None, reason: str, refs: tuple[str, ...], rule: str) -> DecisionAlternative:
    return DecisionAlternative(strategy, None, reason, refs, rule)


def decide(evidence_bundle: Mapping[str, Any], controls: Mapping[str, Any], *, authority=None) -> DecisionResult:
    """Assess poster-defined modes with verified lineage/remediation evidence only."""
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
    refs = _refs(found, "vulnerability.id", "component.name", "component.version", "target.image.reference", "target.image.digest", "dockerfile.path", "build.command", "dependency.graph", "vulnerability.fixed_version")
    if conflicting:
        return DecisionResult("death_is_not_the_end", PROFILE_VERSION, None, None, "CONFLICTING_EVIDENCE",
                              "Scoped lineage/remediation evidence conflicts; Death mode remains unresolved.", conflict_refs,
                              applied_rule_ids=("DINE-MODE-01",))

    missing = [name for name in ("vulnerability.id", "component.name") if not _has(found, name)]
    if missing:
        return DecisionResult("death_is_not_the_end", PROFILE_VERSION, None, None, "INSUFFICIENT_EVIDENCE",
                              "Target vulnerability and affected component identity are required.", refs, tuple(missing), ("DINE-MODE-01",))

    if len({str(value) for value, _ in found.get("vulnerability.id", ())}) != 1:
        return DecisionResult("death_is_not_the_end", PROFILE_VERSION, None, None, "INSUFFICIENT_EVIDENCE",
                              "A single scoped vulnerability is required.", refs, ("single vulnerability scope",), ("DINE-MODE-01",))

    view = resolve_evidence(evidence_bundle, authority=authority)
    target = evidence_bundle.get("request", {}).get("target", {}).get("identity_id")
    lineage = view.relations("image.derived_from", subject=target) if target else ()
    has_lineage = bool(lineage)
    if len({item["object"]["identity_id"] for item in lineage}) > 1:
        return DecisionResult("death_is_not_the_end", PROFILE_VERSION, None, None, "INSUFFICIENT_EVIDENCE",
                              "Multiple base identities make image lineage ambiguous.", refs,
                              ("unambiguous base-image lineage",), ("DINE-MODE-01",))
    has_dockerfile = bool(linked.get(("dockerfile.path", target)))
    has_target_image = bool(linked.get(("target.image.reference", target)))
    has_image_digest = bool(linked.get(("target.image.digest", target)))
    has_rebuild_context = has_dockerfile and bool(linked.get(("build.command", target)))
    correction_refs = set()
    explicit_refs = set()
    implicit_refs = set()
    eligible_pairs = set()
    overwrite_refs_verified = set()
    affected_components = set()
    for affected in view.relations("finding.affects"):
        finding = affected["subject"]["identity_id"]
        component = affected["object"]["identity_id"]
        if not linked.get(("vulnerability.id", finding)) or not linked.get(("component.name", component)):
            continue
        for correction in view.relations("candidate.corrects", object=finding):
            affected_components.add(component)
            correction_refs.update(affected["evidence_reference_ids"] + correction["evidence_reference_ids"])
            candidate = correction["subject"]["identity_id"]
            for link in lineage:
                base = link["object"]["identity_id"]
                for inherited in view.relations("finding.affects", subject=finding, object=base):
                    if any(linked.get((predicate, component)) for predicate in ("component.location", "package.installed_version", "source.path")):
                        for installed in view.relations("candidate.applies_to_image", subject=candidate, object=target):
                            for compatible in view.relations("candidate.compatible", subject=candidate, object=target):
                                for record in (affected, correction, link, inherited, installed, compatible):
                                    overwrite_refs_verified.update(record["evidence_reference_ids"])
                    for newer in view.relations("image.supersedes", object=base):
                        image = newer["subject"]["identity_id"]
                        old_context, new_context = link.get("temporal_context", {}), newer.get("temporal_context", {})
                        try:
                            old_time = datetime.fromisoformat(old_context["observed_at"].replace("Z", "+00:00"))
                            new_time = datetime.fromisoformat(new_context["observed_at"].replace("Z", "+00:00"))
                            chronological = old_time.tzinfo is not None and new_time.tzinfo is not None and new_time > old_time
                        except (KeyError, ValueError, TypeError):
                            chronological = False
                        if image == base or not chronological or not old_context.get("tag") or not new_context.get("tag"):
                            continue
                        for present in view.relations("candidate.applies_to_image", subject=candidate, object=image):
                            for compatible in view.relations("candidate.compatible", subject=candidate, object=image):
                                route_refs = implicit_refs if old_context["tag"] == new_context["tag"] else explicit_refs
                                eligible_pairs.add((candidate, image))
                                for record in (affected, correction, link, inherited, newer, present, compatible):
                                    route_refs.update(record["evidence_reference_ids"])
                                route_refs.update(ref for predicate, subject in (("vulnerability.id", finding), ("component.name", component), ("target.image.reference", target), ("dockerfile.path", target)) for _, evidence_refs in linked.get((predicate, subject), ()) for ref in evidence_refs)
    fixed = bool(correction_refs)
    fixed_refs = tuple(sorted(correction_refs))
    refs = tuple(sorted(set(refs) | correction_refs | {ref for item in lineage for ref in item["evidence_reference_ids"]}))
    if len(eligible_pairs) > 1:
        return DecisionResult("death_is_not_the_end", PROFILE_VERSION, None, None, "INSUFFICIENT_EVIDENCE",
                              "Multiple candidate and base-image pairs remain ambiguous.", refs,
                              ("unambiguous candidate and base-image pair",), ("DINE-MODE-01",))


    candidates: list[DecisionAlternative] = []
    unsupported: list[DecisionAlternative] = []
    missing_reqs: list[str] = []
    if not has_target_image:
        missing_reqs.append("target image identity")
    if not fixed:
        missing_reqs.append("verified candidate correction for the affected finding")

    # IMPLICIT_UPDATE keeps the base tag and needs an evidenced downstream build context.
    if implicit_refs and has_target_image and has_image_digest and has_rebuild_context and fixed:
        implicit_refs = tuple(sorted(implicit_refs))
        candidates.append(_alt("IMPLICIT_UPDATE", None,
                                "IMPLICIT_UPDATE is applicable: verified same-tag upstream image lineage contains the corrected candidate, and target image identity plus original rebuild context are evidenced.",
                                implicit_refs, "DINE-MODE-01"))
    elif has_target_image and fixed and not implicit_refs:
        missing_reqs.append("verified image lineage showing patched base image for same tag")
    elif implicit_refs:
        if not has_image_digest:
            missing_reqs.append("target image digest for unambiguous image identity")
        if not has_dockerfile:
            missing_reqs.append("Dockerfile path for original downstream rebuild context")
        if not linked.get(("build.command", target)):
            missing_reqs.append("recorded downstream rebuild command/context")

    # EXPLICIT_UPDATE: change FROM to newer base tag then rebuild. Map to BASE_IMAGE_CHANGE only when compatible.
    if explicit_refs and has_dockerfile and has_target_image and fixed:
        explicit_refs = tuple(sorted(explicit_refs))
        candidates.append(_alt("EXPLICIT_UPDATE", "BASE_IMAGE_CHANGE",
                               "EXPLICIT_UPDATE is applicable: verified lineage, Dockerfile, target image, and fixed-version evidence support a FROM/base-image migration (VIPER_EXTENSION).",
                               explicit_refs, "DINE-MODE-01"))
    elif has_target_image and fixed:
        if not has_dockerfile:
            missing_reqs.append("Dockerfile/build-context evidence for EXPLICIT_UPDATE")
        if not explicit_refs:
            missing_reqs.append("verified patched and compatible base image lineage for EXPLICIT_UPDATE")

    # OVERWRITE: apply fix in derived image while base remains vulnerable. Requires independent fix evidence.
    if overwrite_refs_verified and fixed and has_target_image:
        overwrite_refs = tuple(sorted(set(refs) | overwrite_refs_verified | set(_refs(found, "component.location", "package.installed_version", "source.path")) | set(fixed_refs)))
        # no existing generic "overwrite" mechanism; record as unsupported mechanism/gap
        unsupported.append(_alt("OVERWRITE", None,
                                "OVERWRITE is applicable by independent fix evidence in target context, but no approved overwrite execution mechanism is available.",
                                overwrite_refs, "DINE-MODE-01"))
    elif has_target_image and not fixed:
        missing_reqs.append("verified fix/corrected candidate evidence for OVERWRITE")

    requested = None
    for key in ("fix_strategy", "FIX_STRATEGY", "strategy", "research_strategy"):
        value = controls.get(key)
        if isinstance(value, str) and value and value not in {"UNSPECIFIED", "UNKNOWN"}:
            requested = value
            break
    if requested is not None:
        known = {"IMPLICIT_UPDATE", "EXPLICIT_UPDATE", "OVERWRITE"}
        if requested not in known:
            return DecisionResult("death_is_not_the_end", PROFILE_VERSION, None, None, "CONTROL_CONFLICT",
                                  "Caller-selected Death mode is not recognized.", refs, (requested,), ("DINE-MODE-01",))
        candidates = [item for item in candidates if item.research_strategy_id == requested]
        unsupported = [item for item in unsupported if item.research_strategy_id == requested]
        if not candidates and not unsupported:
            return DecisionResult("death_is_not_the_end", PROFILE_VERSION, requested, None, "INSUFFICIENT_EVIDENCE",
                                  f"{requested} was requested but required lineage/remediation evidence is missing.", refs,
                                  (f"evidence required for {requested}",), ("DINE-MODE-01",))

    routes = candidates + unsupported
    if len(routes) > 1:
        return DecisionResult("death_is_not_the_end", PROFILE_VERSION, None, None, "MULTIPLE_ALTERNATIVES",
                              "Multiple Death modes are applicable; no approved deterministic selector exists.",
                              tuple(sorted({ref for route in routes for ref in route.evidence_references})),
                              (), ("DINE-MODE-01",), tuple(routes))
    if candidates:
        route = candidates[0]
        return DecisionResult("death_is_not_the_end", PROFILE_VERSION, route.research_strategy_id, None,
                              "SELECTED", route.reason, route.evidence_references, (), (route.applied_rule_id,))
    if unsupported:
        route = unsupported[0]
        return DecisionResult("death_is_not_the_end", PROFILE_VERSION, route.research_strategy_id, None,
                              "UNSUPPORTED_MECHANISM", route.reason, route.evidence_references, (),
                              (route.applied_rule_id,), tuple(unsupported))
    if missing_reqs:
        return DecisionResult("death_is_not_the_end", PROFILE_VERSION, None, None, "INSUFFICIENT_EVIDENCE",
                              "Death mode applicability is not established by current evidence.", refs,
                              tuple(sorted(set(missing_reqs))), ("DINE-MODE-01",))
    return DecisionResult("death_is_not_the_end", PROFILE_VERSION, None, None, "NO_APPLICABLE_REMEDIATION",
                          "No Death mode is applicable from verified lineage/remediation evidence.", refs,
                          (), ("DINE-MODE-01",))
