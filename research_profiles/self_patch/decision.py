"""Deterministic Self-Patch applicability decisions (SA-approved rule families)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from research_profiles.decision import DecisionAlternative, DecisionResult, conflict_references
from research_profiles.viper.decision import _first, _records, _refs
from standalone_patch_assist.assembler.core import _resolve_proposal_subject
from standalone_patch_assist.assembler.resolution import collapse_component_evidence, component_identity_groups, resolve_evidence

PROFILE_VERSION = "1.0.0"
_OS_MANAGERS = {"apt", "apt-get", "apk", "dnf", "yum", "rpm", "dpkg"}
_RULE_IDS = ("SELF-WHOLE-01", "SELF-OS-01", "SELF-PIP-01", "SELF-SOURCE-01")
_DECISION_PREDICATES = {
    "vulnerability.id", "component.name", "component.version", "component.ecosystem", "component.location",
    "package.installed_version", "package.manager", "package.repository", "package.available_version",
    "policy.constraint", "repository.package_available", "vulnerability.fixed_version", "target.os.name",
    "target.architecture", "source.path", "source.checksum", "build.command", "artifact.digest",
    "runtime.process",
}


def _has(found: Mapping[str, list[tuple[Any, tuple[str, ...]]]], *names: str) -> bool:
    return all(_first(found, name) not in (None, "", "UNKNOWN") for name in names)


def _alt(strategy: str, mechanism: str | None, reason: str, refs: tuple[str, ...], rule: str) -> DecisionAlternative:
    return DecisionAlternative(strategy, None, reason, refs, rule)


def decide(evidence_bundle: Mapping[str, Any], controls: Mapping[str, Any], *, authority=None) -> DecisionResult:
    """Evaluate approved Self-Patch rules; applicability is separate from support."""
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
    common_refs = _refs(found, "vulnerability.id", "component.name", "component.version", "package.installed_version")
    base_missing = [name for name in ("vulnerability.id", "component.name") if not _has(found, name)]
    if conflicting:
        return DecisionResult("self_patch", PROFILE_VERSION, None, None, "CONFLICTING_EVIDENCE",
                              "Scoped evidence conflicts; Self-Patch applicability cannot be determined.", conflict_refs,
                              applied_rule_ids=_RULE_IDS)
    if base_missing:
        return DecisionResult("self_patch", PROFILE_VERSION, None, None, "INSUFFICIENT_EVIDENCE",
                              "Target vulnerability and affected component identity are required.", common_refs,
                              tuple(base_missing), _RULE_IDS)

    affected = {subject for predicate, subject in linked if predicate == "component.name"
                and subject in subjects and subjects[subject].get("subject_kind") in {"component", "component_instance"}
                and linked.get(("vulnerability.id", subject))}
    view = resolve_evidence(evidence_bundle, authority=authority)
    bindings = [r for r in view.relations("finding.affects")
                if r["object"]["identity_id"] in subjects
                and linked.get(("component.name", r["object"]["identity_id"]))
                and linked.get(("vulnerability.id", r["subject"]["identity_id"]))]
    affected.update(r["object"]["identity_id"] for r in bindings)
    groups = component_identity_groups(evidence_bundle, affected)
    representatives = collapse_component_evidence(linked, groups)
    if len(groups) != 1:
        return DecisionResult("self_patch", PROFILE_VERSION, None, None, "INSUFFICIENT_EVIDENCE",
                              "Exactly one affected component must be linked to the target vulnerability.", common_refs,
                              ("target vulnerability and component binding",), _RULE_IDS)
    subject = next(iter(representatives.values()))
    for predicate in ("component.name", "component.version", "component.ecosystem", "component.location",
                      "package.installed_version", "package.manager", "package.repository", "package.available_version",
                      "repository.package_available", "policy.constraint", "vulnerability.fixed_version", "source.path", "source.commit",
                      "source.checksum", "build.command", "artifact.digest"):
        found[predicate] = linked.get((predicate, subject), [])

    # Common gates from SA table: target identity/CVE/component binding, affected version, corrected candidate,
    # controls/conflict gates. Missing corrected candidate is recorded per rule where relevant.
    fixed = _first(found, "vulnerability.fixed_version")
    fixed_refs = _refs(found, "vulnerability.fixed_version")
    findings = {r["subject"]["identity_id"] for r in bindings if r["object"]["identity_id"] == subject}
    verified_candidates = [(r, view.candidate_availability(r["subject"]["identity_id"]),
                            view.relations("candidate.compatible", subject=r["subject"]["identity_id"], object=subject))
                           for r in view.relations("candidate.corrects") if r["object"]["identity_id"] in findings]
    verified_candidates = [(r, refs, compatible) for r, refs, compatible in verified_candidates if refs and compatible]
    candidate_refs = {ref for r, refs, compatible in verified_candidates for ref in (*r["evidence_reference_ids"], *refs,
                      *(ref for item in compatible for ref in item["evidence_reference_ids"]))}
    candidate_refs.update(ref for r in bindings if r["object"]["identity_id"] == subject for ref in r["evidence_reference_ids"])
    available = len({r["subject"]["identity_id"] for r, _, _ in verified_candidates}) == 1
    component_refs = _refs(found, "vulnerability.id", "component.name", "component.version", "component.ecosystem", "package.installed_version")
    manager = _first(found, "package.manager")
    manager_name = str(manager).lower() if manager not in (None, "", "UNKNOWN") else ""
    pkg_owned = _has(found, "package.installed_version", "package.manager")
    os_owned = pkg_owned and manager_name in _OS_MANAGERS
    controls_block_broad = str(controls.get("allow_broad_update", "")).lower() in {"false", "no", "deny", "denied"} or str(controls.get("change_scope", "")).lower() in {"targeted", "minimal"}
    broad_allowed = not controls_block_broad
    has_transaction_impact = _has(found, "policy.constraint") or _has(found, "repository.package_available")
    source_has_digest = _has(found, "source.checksum") or _has(found, "artifact.digest")
    source_has_recipe = _has(found, "build.command") or (_has(found, "source.path") and _has(found, "build.command"))
    source_has_destination = _has(found, "component.location") or _has(found, "component.location")
    pip_owned = pkg_owned and manager_name == "pip"
    pip_env = _has(found, "runtime.process") or _has(found, "runtime.process") or _has(found, "runtime.process")
    pip_location = _has(found, "component.location") or _has(found, "source.path")

    candidates: list[DecisionAlternative] = []
    unsupported: list[DecisionAlternative] = []
    missing: list[str] = []

    # SELF-WHOLE-01 (VIPER_EXTENSION): Whole Upgrade experimental comparator.
    if os_owned:
        refs = tuple(sorted(set(component_refs) | set(_refs(found, "package.manager", "package.repository", "package.available_version", "policy.constraint", "repository.package_available")) | set(fixed_refs) | candidate_refs))
        whole_missing = []
        if not available:
            whole_missing.append("verified corrected candidate availability and compatibility")
        if not has_transaction_impact:
            whole_missing.append("transaction impact/package-set evidence")
        if not broad_allowed:
            return DecisionResult("self_patch", PROFILE_VERSION, "WHOLE_UPGRADE", None, "CONTROL_CONFLICT",
                                  "Whole Upgrade is excluded by caller controls that forbid broad package-manager changes.",
                                  refs, ("broad update permitted by controls",), ("SELF-WHOLE-01",))
        if whole_missing:
            missing.extend(whole_missing)
        else:
            unsupported.append(_alt("WHOLE_UPGRADE", None,
                                    "Whole Upgrade is applicable by verified OS package ownership and fixed-candidate evidence, but whole-upgrade execution is deferred to RD-06.",
                                    refs, "SELF-WHOLE-01"))

    # SELF-OS-01 (VIPER_EXTENSION): targeted OS package.
    if os_owned:
        refs = tuple(sorted(set(component_refs) | set(_refs(found, "package.manager", "package.repository", "package.available_version")) | set(fixed_refs) | candidate_refs))
        os_missing = []
        if not available:
            os_missing.append("verified corrected candidate availability and compatibility")
        if os_missing:
            missing.extend(os_missing)
        else:
            candidates.append(_alt("TARGETED_OS_PACKAGE", "PACKAGE_CHANGE",
                                   "Affected component is OS-package-owned with a verified fixed candidate; targeted package remediation is applicable.",
                                   refs, "SELF-OS-01"))
    elif pkg_owned and manager_name not in _OS_MANAGERS and manager_name != "pip":
        # package-owned but manager unsupported by existing PACKAGE_CHANGE contract
        refs = tuple(sorted(set(component_refs) | set(_refs(found, "package.manager")) | set(fixed_refs)))
        unsupported.append(_alt("TARGETED_OS_PACKAGE", None,
                                "Package ownership is evidenced but the package manager is outside the supported OS PACKAGE_CHANGE contract.",
                                refs, "SELF-OS-01"))

    # SELF-PIP-01 (VIPER_EXTENSION): targeted pip-managed distribution.
    if pip_owned:
        refs = tuple(sorted(set(component_refs) | set(_refs(found, "package.manager", "runtime.process", "runtime.process", "runtime.process", "component.location", "source.path")) | set(fixed_refs)))
        pip_missing = []
        if not pip_env:
            pip_missing.append("python interpreter/virtual environment evidence")
        if not pip_location:
            pip_missing.append("installed distribution location/ownership evidence")
        if fixed in (None, "", "UNKNOWN"):
            pip_missing.append("verified fixed wheel/sdist candidate")
        if not _has(found, "component.location") and not _has(found, "component.location"):
            pip_missing.append("installation destination/placement evidence")
        if pip_missing:
            missing.extend(pip_missing)
        else:
            unsupported.append(_alt("TARGETED_PIP_PACKAGE", None,
                                    "Pip-managed distribution is evidenced, but pip remediation execution is deferred to RD-06.",
                                    refs, "SELF-PIP-01"))

    # SELF-SOURCE-01 (VIPER_EXTENSION): source build/install.
    source_signals = _has(found, "source.path") or _has(found, "source.commit") or _has(found, "source.checksum")
    if source_signals and not os_owned and not pip_owned:
        refs = tuple(sorted(set(component_refs) | set(_refs(found, "source.path", "source.commit", "source.checksum", "artifact.digest", "build.command", "build.command", "component.location", "component.location", "target.architecture")) | set(fixed_refs)))
        source_missing = []
        if not source_has_digest:
            source_missing.append("immutable corrected source/commit/digest")
        if not source_has_recipe:
            source_missing.append("documented build instructions")
        if not source_has_destination:
            source_missing.append("verified install destination/ownership evidence")
        if not _has(found, "target.architecture") and not _has(found, "target.architecture"):
            source_missing.append("architecture compatibility evidence")
        if fixed in (None, "", "UNKNOWN"):
            source_missing.append("verified corrected candidate version/reference")
        if source_missing:
            missing.extend(source_missing)
        else:
            unsupported.append(_alt("TARGETED_SOURCE_BUILD", None,
                                    "Source-build remediation inputs are evidenced, but source-build execution is deferred to RD-06.",
                                    refs, "SELF-SOURCE-01"))

    requested = None
    for key in ("fix_strategy", "FIX_STRATEGY", "strategy", "research_strategy"):
        value = controls.get(key)
        if isinstance(value, str) and value and value not in {"UNSPECIFIED", "UNKNOWN"}:
            requested = value
            break
    if requested is not None:
        known = {"WHOLE_UPGRADE", "TARGETED_OS_PACKAGE", "TARGETED_PIP_PACKAGE", "TARGETED_SOURCE_BUILD"}
        if requested not in known:
            return DecisionResult("self_patch", PROFILE_VERSION, None, None, "CONTROL_CONFLICT",
                                  "Caller-selected Self-Patch strategy is not recognized.", common_refs, (requested,), _RULE_IDS)
        candidates = [item for item in candidates if item.research_strategy_id == requested]
        unsupported = [item for item in unsupported if item.research_strategy_id == requested]
        missing = [] if (candidates or unsupported) else [f"applicability evidence for {requested}"]

    if len(candidates) + len(unsupported) > 1:
        routes = tuple(candidates + unsupported)
        return DecisionResult("self_patch", PROFILE_VERSION, None, None, "MULTIPLE_ALTERNATIVES",
                              "Multiple Self-Patch approaches are independently applicable; no approved tie break exists.",
                              tuple(sorted({ref for route in routes for ref in route.evidence_references})),
                              (), tuple(route.applied_rule_id for route in routes), routes)
    if candidates:
        route = candidates[0]
        return DecisionResult("self_patch", PROFILE_VERSION, route.research_strategy_id, None,
                              "SELECTED", route.reason, route.evidence_references, (), (route.applied_rule_id,))
    if unsupported:
        route = unsupported[0]
        return DecisionResult("self_patch", PROFILE_VERSION, route.research_strategy_id, None,
                              "UNSUPPORTED_MECHANISM", route.reason, route.evidence_references, (),
                              (route.applied_rule_id,), tuple(unsupported))
    if missing:
        return DecisionResult("self_patch", PROFILE_VERSION, None, None, "INSUFFICIENT_EVIDENCE",
                              "Self-Patch applicability is not established by current evidence.", common_refs,
                              tuple(sorted(set(missing))), _RULE_IDS)
    return DecisionResult("self_patch", PROFILE_VERSION, None, None, "NO_APPLICABLE_REMEDIATION",
                          "No approved Self-Patch approach is applicable for the verified evidence.", common_refs,
                          (), _RULE_IDS)
