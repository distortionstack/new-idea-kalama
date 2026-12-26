"""Deterministic FOB applicability decisions for approved evidence-bound rules."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import unquote

from research_profiles.decision import DecisionAlternative, DecisionResult, conflict_references
from research_profiles.viper.decision import _first, _records, _refs
from standalone_patch_assist.assembler.core import _resolve_proposal_subject
from standalone_patch_assist.assembler.resolution import collapse_component_evidence, component_identity_groups, resolve_evidence

PROFILE_VERSION = "1.0.0"
_OS_MANAGERS = {"apt", "apt-get", "apk", "dnf", "yum", "rpm", "dpkg"}
_DECISION_PREDICATES = {
    "vulnerability.id", "component.name", "component.version", "component.ecosystem", "component.purl",
    "component.location", "package.installed_version", "package.manager", "package.repository",
    "package.available_version", "vulnerability.fixed_version", "dependency.name", "dependency.version",
    "dependency.constraint", "dependency.graph", "source.path", "source.checksum", "source.release",
    "build.command", "build.result", "artifact.digest", "artifact.url", "artifact.media_type",
    "target.image.reference", "dockerfile.path", "runtime.process", "runtime.version",
}
_PATCH_TACTICS = frozenset({
    "FOB-01", "FOB-02", "FOB-04", "FOB-05", "FOB-06", "FOB-07", "FOB-08", "FOB-09", "FOB-10",
    "FOB-11", "FOB-12", "FOB-13", "FOB-15", "FOB-16", "FOB-17", "FOB-18", "FOB-20",
})
_ALL = tuple(sorted(_PATCH_TACTICS))


def _has(found: Mapping[str, list[tuple[Any, tuple[str, ...]]]], *names: str) -> bool:
    return all(_first(found, name) not in (None, "", "UNKNOWN") for name in names)


def _alt(strategy: str, mechanism: str | None, reason: str, refs: tuple[str, ...], rule: str) -> DecisionAlternative:
    return DecisionAlternative(strategy, None, reason, refs, rule)


def _package_identity_name(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    if value.startswith("pkg:"):
        value = value.split("/", 1)[-1].split("@", 1)[0]
    return unquote(value).casefold() or None


def decide(evidence_bundle: Mapping[str, Any], controls: Mapping[str, Any], *, authority=None) -> DecisionResult:
    """Evaluate approved FOB rules as evidence-bound applicability, not label-only selection."""
    if not isinstance(evidence_bundle, Mapping) or not isinstance(controls, Mapping):
        raise TypeError("evidence_bundle and controls must be mappings")
    requested = next((controls[key] for key in ("fix_strategy", "FIX_STRATEGY", "strategy", "research_strategy", "tactic_id")
                      if isinstance(controls.get(key), str) and controls[key] not in {"", "UNSPECIFIED", "UNKNOWN"}), None)
    if requested is not None and requested not in _PATCH_TACTICS:
        return DecisionResult("fixing_outside_the_box", PROFILE_VERSION, requested, None, "UNSUPPORTED_MECHANISM",
                              f"{requested} is outside the active patch-only FOB scope.", (), (), (requested,))
    identities = {item["subject_id"]: item for item in evidence_bundle.get("identities", {}).get("subjects", ())}
    observations = []
    for record in evidence_bundle.get("observations", ()):
        if (isinstance(record, Mapping) and isinstance(record.get("subject_proposal"), Mapping)
                and record["subject_proposal"].get("subject_kind") in {"component", "component_instance"}):
            resolved = _resolve_proposal_subject(record["subject_proposal"], identities)
            record = {**record, "subject_ref": resolved if resolved is not None else ("unresolved", record.get("observation_id"))}
            record.pop("subject_proposal")
        observations.append(record)
    found, conflicting, conflict_refs, linked = _records({**evidence_bundle, "observations": observations})
    conflict_refs = tuple(sorted(set(conflict_refs) | set(conflict_references(linked, _DECISION_PREDICATES))))
    conflicting = bool(conflict_refs)
    refs_common = _refs(found, "vulnerability.id", "component.name", "component.version", "package.installed_version", "component.purl", "source.path")
    if conflicting:
        return DecisionResult("fixing_outside_the_box", PROFILE_VERSION, None, None, "CONFLICTING_EVIDENCE",
                              "Scoped evidence conflicts; FOB applicability cannot be determined.", conflict_refs,
                              applied_rule_ids=_ALL)

    base_missing = [name for name in ("vulnerability.id", "component.name") if not _has(found, name)]
    if base_missing:
        return DecisionResult("fixing_outside_the_box", PROFILE_VERSION, None, None, "INSUFFICIENT_EVIDENCE",
                              "Target vulnerability and affected component identity are required for FOB assessment.", refs_common,
                              tuple(base_missing), _ALL)

    subjects = {item.get("subject_id") for item in evidence_bundle.get("identities", {}).get("subjects", ())
                if isinstance(item, Mapping) and item.get("subject_kind") in {"component", "component_instance"}}
    affected = {subject for predicate, subject in linked if predicate == "component.name" and subject in subjects
                and linked.get(("vulnerability.id", subject))}
    view = resolve_evidence(evidence_bundle, authority=authority)
    binding_relations = [relation for relation in view.relations("finding.affects")
                         if relation["object"]["identity_id"] in subjects
                         and linked.get(("component.name", relation["object"]["identity_id"]))
                         and linked.get(("vulnerability.id", relation["subject"]["identity_id"]))]
    affected.update(relation["object"]["identity_id"] for relation in binding_relations)
    # shortcut: cross-subject relations are not resolved, upgrade when relation semantics are defined.
    groups = component_identity_groups(evidence_bundle, affected)
    representatives = collapse_component_evidence(linked, groups)
    if len(groups) != 1:
        return DecisionResult("fixing_outside_the_box", PROFILE_VERSION, None, None, "INSUFFICIENT_EVIDENCE",
                              "Exactly one affected component must be linked to the target vulnerability.", refs_common,
                              ("target vulnerability and component binding",), _ALL)
    subject = next(iter(representatives.values()))
    for predicate in ("vulnerability.id", "component.name", "component.version", "component.ecosystem", "component.purl",
                      "package.installed_version", "package.manager", "package.repository", "package.available_version",
                      "vulnerability.fixed_version", "source.path", "runtime.process", "runtime.version"):
        found[predicate] = linked.get((predicate, subject), [])
    manager = str(_first(found, "package.manager") or "").lower()
    pkg_owned = _has(found, "package.installed_version", "package.manager")
    os_owned = pkg_owned and manager in _OS_MANAGERS
    bound_graph = [(edge, refs) for (predicate, parent), entries in linked.items() if predicate == "dependency.graph"
                   for edge, refs in entries if isinstance(edge, Mapping) and edge.get("from_ref") == parent
                   and edge.get("to_ref") == subject and edge.get("relationship") in {"direct", "transitive"}
                   and (edge.get("declared_dependency_ref") == subject or edge.get("resolved_dependency_ref") == subject)
                   and (edge.get("declaration_source") or edge.get("resolution_source"))]
    found["dependency.graph"] = bound_graph
    dep_control = _has(found, "source.path") and (_has(found, "component.purl") or bool(bound_graph))
    fixed = _has(found, "vulnerability.fixed_version")
    fixed_refs = _refs(found, "vulnerability.fixed_version")
    component_refs = _refs(found, "vulnerability.id", "component.name", "component.version", "component.ecosystem", "package.installed_version", "component.purl", "source.path", "dependency.graph")
    location_subjects = {subject for subject in affected if linked.get(("component.location", subject))}

    candidates: list[DecisionAlternative] = []
    unsupported: list[DecisionAlternative] = []
    missing: list[str] = []

    # FOB-01: dependency/BOM or verified file-based install; only verified package ownership can map conditionally.
    fob01_refs = tuple(sorted(set(component_refs) | set(fixed_refs) | set(_refs(found, "package.manager", "component.location"))))
    if dep_control and fixed:
        candidates.append(_alt("FOB-01", "DEPENDENCY_CHANGE",
                               "FOB-01 is applicable: affected library has verified dependency/manifest control and a fixed version is evidenced.",
                               tuple(sorted(set(component_refs) | set(fixed_refs))), "FOB-01"))
    elif os_owned and fixed:
        candidates.append(_alt("FOB-01", "PACKAGE_CHANGE",
                               "FOB-01 is applicable conditionally via verified package ownership and fixed version (VIPER_EXTENSION mapping).",
                               tuple(sorted(set(component_refs) | set(fixed_refs) | set(_refs(found, "package.manager")))), "FOB-01"))
    elif dep_control or os_owned:
        missing.append("FOB-01 verified fixed release/candidate")

    # FOB-02 runtime upgrade
    runtime_refs = tuple(sorted(set(component_refs) | set(_refs(found, "runtime.process", "runtime.version", "target.image.reference", "dockerfile.path", "package.manager")) | set(fixed_refs)))
    if _has(found, "runtime.process") and fixed and dep_control:
        candidates.append(_alt("FOB-02", "DEPENDENCY_CHANGE", "FOB-02 is applicable for a declared runtime with dependency control and verified fixed runtime.", runtime_refs, "FOB-02"))
    elif _has(found, "runtime.process") and fixed and os_owned:
        candidates.append(_alt("FOB-02", "PACKAGE_CHANGE", "FOB-02 is applicable for an OS-owned runtime with verified fixed version.", runtime_refs, "FOB-02"))
    elif _has(found, "runtime.process") and fixed and _has(found, "dockerfile.path", "target.image.reference"):
        unsupported.append(_alt("FOB-02", None, "FOB-02 runtime base-image migration is evidenced but BASE_IMAGE_CHANGE mapping needs verified inherited-base lineage beyond current FOB rule.", runtime_refs, "FOB-02"))
    elif _has(found, "runtime.process"):
        missing.append("FOB-02 verified runtime owner and fixed runtime")

    # FOB-03 utilities
    util_refs = tuple(sorted(set(component_refs) | set(_refs(found, "package.manager", "component.location")) | set(fixed_refs)))
    if _has(found, "component.name") and fixed and os_owned:
        candidates.append(_alt("FOB-03", "PACKAGE_CHANGE", "FOB-03 is applicable when the affected utility is OS-package-owned and a fixed version is verified.", util_refs, "FOB-03"))
    elif _has(found, "component.name") and fixed and dep_control:
        candidates.append(_alt("FOB-03", "DEPENDENCY_CHANGE", "FOB-03 is applicable when the affected utility is BOM-controlled and a fixed version is verified.", util_refs, "FOB-03"))

    # FOB-04 downgrade to stable version
    downgrade = _has(found, "dependency.version") or _has(found, "package.available_version")
    downgrade_refs = tuple(sorted(set(component_refs) | set(_refs(found, "dependency.version", "package.available_version"))))
    if downgrade and dep_control:
        candidates.append(_alt("FOB-04", "DEPENDENCY_CHANGE", "FOB-04 is applicable when a verified safe older version exists for a dependency-controlled component.", downgrade_refs, "FOB-04"))
    elif downgrade and os_owned:
        candidates.append(_alt("FOB-04", "PACKAGE_CHANGE", "FOB-04 is applicable conditionally for an OS-owned package with verified safe older version evidence.", downgrade_refs, "FOB-04"))
    elif downgrade:
        missing.append("FOB-04 ownership/manifest control for downgrade")

    # Source-patch tactics FOB-05..13 require source/build context and reviewed causal patch evidence.
    source_patch = _has(found, "source.path") and (_has(found, "build.command") or _has(found, "build.command"))
    patch_refs = tuple(sorted(set(component_refs) | set(_refs(found, "source.path", "build.command", "build.command", "vulnerability.fixed_version"))))
    if source_patch and fixed:
        for tactic, reason in (
            ("FOB-05", "FOB-05 is applicable only as a source-patch route: source/build context and fixed-candidate evidence exist, but reviewed reorder patch remains required."),
            ("FOB-06", "FOB-06 is applicable only as a source-patch route: source/build context exists; reviewed refactor/fix is required."),
            ("FOB-07", "FOB-07 is applicable only as a source-patch route: source/build context exists; reviewed protective measure linked to target is required."),
            ("FOB-08", "FOB-08 is applicable as a source-patch backport route when source/build context and fixed reference exist; branch compatibility remains required."),
            ("FOB-09", "FOB-09 cannot be selected from label alone; source context exists but causal security effect evidence is required."),
            ("FOB-10", "FOB-10 requires reviewed security-effect evidence; source/build context alone is insufficient."),
            ("FOB-11", "FOB-11 requires schema/spec source and causal correction evidence; current evidence is insufficient."),
            ("FOB-12", "FOB-12 requires utility integration evidence; source/build context alone is insufficient."),
            ("FOB-13", "FOB-13 requires feature-change causal evidence; source/build context alone is insufficient."),
        ):
            if tactic in {"FOB-08"}:
                unsupported.append(_alt(tactic, None, reason + " (RD-06 source-patch contract).", patch_refs, tactic))
            else:
                missing.append(f"{tactic} reviewed causal patch/effect evidence")
    elif _has(found, "source.path"):
        missing.extend([f"FOB-0{i} source/build and reviewed fix evidence" for i in range(5, 10)] + [f"FOB-{i} source/build and reviewed fix evidence" for i in range(10, 14)])

    # FOB-15 alternative libraries
    alt_refs = tuple(sorted(set(component_refs) | set(_refs(found, "dependency.name", "dependency.version", "component.location")) | set(fixed_refs)))
    if _has(found, "dependency.name") and dep_control:
        unsupported.append(_alt("FOB-15", None, "FOB-15 alternative library is evidenced but API adaptation/migration validation is RD-06.", alt_refs, "FOB-15"))
    elif _has(found, "dependency.name") and _has(found, "component.location"):
        unsupported.append(_alt("FOB-15", None, "FOB-15 file-based replacement is evidenced but verified replacement/compatibility contract is RD-06.", alt_refs, "FOB-15"))

    # FOB-21 remove problematic components
    removal_refs = tuple(sorted(set(component_refs) | set(_refs(found, "package.manager", "component.location"))))
    if os_owned and _has(found, "component.name"):
        unsupported.append(_alt("FOB-21", None, "FOB-21 package removal may be applicable but removal contracts/impact checks are RD-06.", removal_refs, "FOB-21"))
    elif dep_control and _has(found, "component.name"):
        unsupported.append(_alt("FOB-21", None, "FOB-21 BOM removal may be applicable but removal contracts/impact checks are RD-06.", removal_refs, "FOB-21"))
    elif location_subjects:
        location_refs = {ref for subject in location_subjects for _, refs in linked[("component.location", subject)] for ref in refs}
        unsupported.append(_alt("FOB-21", None, "FOB-21 artifact removal may be applicable but ownership/impact validation is RD-06.", tuple(sorted(set(component_refs) | location_refs)), "FOB-21"))

    # FOB-23 rollback/restore files
    findings = {r["subject"]["identity_id"] for r in binding_relations if r["object"]["identity_id"] == subject}
    resources = {r.get("resource_id"): r for r in evidence_bundle.get("identities", {}).get("resources", ())}
    for relation in view.relations("artifact.previously_used", object=subject):
        prior = relation["subject"]["identity_id"]
        candidate = resources.get(prior, {}).get("candidate_id", prior)
        correction = [r for r in view.relations("candidate.corrects", subject=candidate)
                      if r["object"]["identity_id"] in findings]
        digest = linked.get(("artifact.digest", prior), ())
        location = linked.get(("component.location", subject), ())
        if not correction or not digest or not location:
            continue
        refs = {ref for r in (relation, *correction, *binding_relations) for ref in r["evidence_reference_ids"]}
        refs.update(ref for _, values in (*digest, *location) for ref in values)
        unsupported.append(_alt("FOB-23", None, "FOB-23 file restore has prior artifact evidence but restore integrity/compatibility validation is RD-06.",
                                tuple(sorted(set(component_refs) | refs)), "FOB-23"))
    if _has(found, "artifact.digest") and _has(found, "component.location") and not any(r.research_strategy_id == "FOB-23" for r in unsupported):
        missing.append("FOB-23 verified prior artifact and affected-instance binding")

    # FOB-24 switching branches
    if _has(found, "source.release") and source_patch and fixed:
        unsupported.append(_alt("FOB-24", None, "FOB-24 branch switch requires source rebuild/branch verification and is RD-06.",
                                tuple(sorted(set(patch_refs) | set(_refs(found, "source.release")))), "FOB-24"))

    # FOB-27 preprocessing files
    if _has(found, "build.result") and _has(found, "component.location"):
        unsupported.append(_alt("FOB-27", None, "FOB-27 file preprocessing is evidenced but transformation contract/validation is RD-06.",
                                tuple(sorted(set(component_refs) | set(_refs(found, "build.result", "component.location")))), "FOB-27"))

    # FOB-29 triggering builds
    build_refs = tuple(sorted(set(component_refs) | set(_refs(found, "dockerfile.path", "target.image.reference", "source.path", "build.command")) | set(fixed_refs)))
    if _has(found, "dockerfile.path") and fixed and _has(found, "target.image.reference"):
        unsupported.append(_alt("FOB-29", None, "FOB-29 rebuild is evidenced only as a proposed route; original build-context/lineage verification is RD-06.", build_refs, "FOB-29"))
    elif source_patch and fixed:
        unsupported.append(_alt("FOB-29", None, "FOB-29 source rebuild is evidenced but corrected-input/build-context verification is RD-06.", build_refs, "FOB-29"))

    # FOB-30 reproduce/verify components
    if source_patch:
        unsupported.append(_alt("FOB-30", None, "FOB-30 reproduction is diagnostic unless corrected source/install is verified; execution contract is RD-06.", patch_refs, "FOB-30"))

    # FOB-31 is adding a necessary component, not changing the affected package's version.
    target_id = evidence_bundle.get("request", {}).get("target", {}).get("identity_id")
    component_name = _package_identity_name(_first(found, "component.name"))
    component_purl = _package_identity_name(_first(found, "component.purl"))
    candidates_by_id = {item.get("candidate_id"): item for item in evidence_bundle.get("identities", {}).get("candidates", ())
                        if isinstance(item, Mapping) and item.get("candidate_id")}
    fob31_refs: set[str] = set()
    for binding in binding_relations:
        finding_id = binding["subject"]["identity_id"]
        component_id = binding["object"]["identity_id"]
        if component_id != subject or not linked.get(("package.manager", subject)):
            continue
        for correction in view.relations("candidate.corrects", object=finding_id):
            candidate_id = correction["subject"]["identity_id"]
            candidate = candidates_by_id.get(candidate_id, {})
            candidate_kind = str(candidate.get("candidate_type", "")).casefold().replace("-", "_")
            candidate_name = _package_identity_name(candidate.get("name") or candidate.get("display_name"))
            candidate_purl = _package_identity_name(candidate.get("purl"))
            distinct = (candidate_name and component_name and candidate_name != component_name)
            if candidate_purl and component_purl:
                distinct = candidate_purl != component_purl
            compatible = tuple(relation for relation in view.relations("candidate.compatible", subject=candidate_id)
                               if relation["object"]["identity_id"] in {subject, target_id})
            available_refs = view.candidate_availability(candidate_id)
            if (candidate_kind not in {"package", "os_package"} or not distinct or not compatible or not available_refs):
                continue
            fob31_refs.update(binding["evidence_reference_ids"])
            fob31_refs.update(correction["evidence_reference_ids"])
            fob31_refs.update(ref for relation in compatible for ref in relation["evidence_reference_ids"])
            fob31_refs.update(available_refs)
            fob31_refs.update(_refs(found, "package.manager", "component.name", "vulnerability.id"))
            candidates.append(_alt(
                "FOB-31", None,
                "FOB-31 is applicable only for a distinct, available package component that is authority-verified to correct the bound finding and is compatible with the target.",
                tuple(sorted(fob31_refs)), "FOB-31",
            ))

    candidates = [item for item in candidates if item.research_strategy_id in _PATCH_TACTICS]
    unsupported = [item for item in unsupported if item.research_strategy_id in _PATCH_TACTICS]
    if requested is not None:
        candidates = [item for item in candidates if item.research_strategy_id == requested]
        unsupported = [item for item in unsupported if item.research_strategy_id == requested]
        if not candidates and not unsupported:
            return DecisionResult("fixing_outside_the_box", PROFILE_VERSION, requested, None, "INSUFFICIENT_EVIDENCE",
                                  f"{requested} was requested but required evidence is missing or not applicable.", refs_common,
                                  (f"evidence required for {requested}",), (requested,))

    actionable = candidates + unsupported
    if len(actionable) > 1:
        routes = tuple(actionable)
        return DecisionResult("fixing_outside_the_box", PROFILE_VERSION, None, None, "MULTIPLE_ALTERNATIVES",
                              "Multiple FOB tactics are conditionally applicable; no approved deterministic selector exists.",
                              tuple(sorted({ref for route in routes for ref in route.evidence_references})),
                              (), tuple(dict.fromkeys(route.applied_rule_id for route in routes)), routes)
    if candidates:
        route = candidates[0]
        return DecisionResult("fixing_outside_the_box", PROFILE_VERSION, route.research_strategy_id, None,
                              "SELECTED", route.reason, route.evidence_references, (), (route.applied_rule_id,))
    if unsupported:
        route = unsupported[0]
        return DecisionResult("fixing_outside_the_box", PROFILE_VERSION, route.research_strategy_id, None,
                              "UNSUPPORTED_MECHANISM", route.reason, route.evidence_references, (),
                              (route.applied_rule_id,), (route,))
    if missing:
        return DecisionResult("fixing_outside_the_box", PROFILE_VERSION, None, None, "INSUFFICIENT_EVIDENCE",
                              "Available patch tactics require additional evidence.",
                              refs_common, tuple(sorted(set(missing))), _ALL)

    return DecisionResult("fixing_outside_the_box", PROFILE_VERSION, None, None, "NO_APPLICABLE_REMEDIATION",
                          "No active patch tactic is applicable to the available evidence.", refs_common, (), _ALL)
