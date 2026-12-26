"""Deterministic VIPER mechanism applicability; prompt readiness belongs to the assembler."""

from __future__ import annotations

from collections import defaultdict
from pathlib import PurePosixPath
from typing import Any, Mapping

from research_profiles.decision import DecisionAlternative, DecisionResult
from standalone_patch_assist.assembler.core import _resolve_proposal_subject
from standalone_patch_assist.assembler.resolution import collapse_component_evidence, component_identity_groups, resolve_evidence


PROFILE_VERSION = "1.0.0"
_RULES = (
    ("VIPER-PACKAGE-01", "PACKAGE_CHANGE"),
    ("VIPER-DEPENDENCY-01", "DEPENDENCY_CHANGE"),
    ("VIPER-ARTIFACT-01", "ARTIFACT_REPLACEMENT"),
    ("VIPER-BASE-01", "BASE_IMAGE_CHANGE"),
)
# dpkg establishes Debian system-package ownership.  It does not establish
# apt, repository metadata, or an upgrade transaction.
_OS_MANAGERS = {"apt", "apt-get", "apk", "dnf", "yum", "rpm", "dpkg"}
_MANIFESTS = {
    "pom.xml": "pkg:maven/",
    "package.json": "pkg:npm/",
    "package-lock.json": "pkg:npm/",
    "yarn.lock": "pkg:npm/",
    "requirements.txt": "pkg:pypi/",
}
_DECISION_PREDICATES = {
    "vulnerability.id", "component.name", "component.purl", "component.location",
    "package.installed_version", "package.manager", "source.path",
    "artifact.media_type", "artifact.url", "artifact.digest",
    "target.image.reference", "dockerfile.path", "scanner.finding",
}


def _value(record: Mapping[str, Any]) -> Any:
    value = record.get("value")
    return value.get("value") if isinstance(value, Mapping) and "value" in value else value


def _references(record: Mapping[str, Any], valid: set[str]) -> tuple[str, ...]:
    refs = record.get("evidence_reference_ids", record.get("evidence_references", ()))
    return tuple(sorted({ref for ref in refs if isinstance(ref, str) and ref in valid}))


def _records(bundle: Mapping[str, Any]) -> tuple[dict[str, list[tuple[Any, tuple[str, ...]]]], bool, tuple[str, ...], dict[tuple[str, Any], list[tuple[Any, tuple[str, ...]]]]]:
    valid = {r.get("evidence_reference_id") for r in bundle.get("evidence_references", ()) if isinstance(r, Mapping)}
    request = bundle.get("request", {})
    definitions = {item["task_definition_id"]: item for item in request.get("task_definitions", ())}
    scoped_attempts = {
        attempt: definitions.get(task.get("task_definition_id"), {}).get("provider_id")
        for task in bundle.get("tasks", ())
        if task.get("request_id") == request.get("request_id") and task.get("target") == request.get("target")
        for attempt in task.get("attempt_ids", ())
    }
    found: dict[str, list[tuple[Any, tuple[str, ...]]]] = defaultdict(list)
    by_subject: dict[tuple[str, Any], list[tuple[Any, tuple[str, ...]]]] = defaultdict(list)
    conflict = False
    conflict_refs: set[str] = set()
    facts = bundle.get("fact_registry", {}).get("facts", ())
    for record in (*facts, *bundle.get("observations", ())):
        if not isinstance(record, Mapping) or not isinstance(record.get("predicate"), str):
            continue
        attempt = record.get("origin_attempt_id")
        if attempt not in scoped_attempts:
            continue
        if record["predicate"] in {"package.manager", "package.installed_version"} and scoped_attempts[attempt] != "package-context":
            continue
        if record["predicate"] == "artifact.url" and scoped_attempts[attempt] == "maven-registry-metadata":
            continue
        refs = _references(record, valid)
        if not refs:
            continue
        state = str(record.get("status", "UNKNOWN")).upper()
        verification = record.get("verification")
        checks = verification.values() if isinstance(verification, Mapping) else ()
        if state == "CONFLICTING":
            if record["predicate"] in _DECISION_PREDICATES:
                conflict = True
                conflict_refs.update(refs)
            continue
        if state in {"UNKNOWN", "REJECTED"} or any(isinstance(v, str) and v in {"FAILED", "INCONCLUSIVE", "NOT_CHECKED", "NOT_APPLICABLE"} for v in checks):
            continue
        value = _value(record)
        if value in (None, "", "UNKNOWN"):
            continue
        if record["predicate"] == "component.ecosystem" and isinstance(value, str):
            value = {"deb": "debian"}.get(value.lower(), value.lower())
        found[record["predicate"]].append((value, refs))
        by_subject[(record["predicate"], _subject(record))].append((value, refs))
    for (predicate, _), entries in by_subject.items():
        if predicate not in _DECISION_PREDICATES:
            continue
        values = {repr(value) for value, _ in entries}
        if len(values) > 1:
            conflict = True
            conflict_refs.update(ref for _, refs in entries for ref in refs)
    return found, conflict, tuple(sorted(conflict_refs)), by_subject


def _first(found: Mapping[str, list[tuple[Any, tuple[str, ...]]]], name: str) -> Any:
    values = found.get(name, ())
    return values[0][0] if values else None


def _refs(found: Mapping[str, list[tuple[Any, tuple[str, ...]]]], *names: str) -> tuple[str, ...]:
    return tuple(sorted({ref for name in names for _, refs in found.get(name, ()) for ref in refs}))


def _subject(record: Mapping[str, Any]) -> Any:
    subject = record.get("subject")
    if isinstance(subject, Mapping):
        return subject.get("identity_id")
    proposal = record.get("subject_proposal")
    if isinstance(proposal, Mapping):
        return proposal.get("discovery_ref")
    return record.get("subject_ref")


def _base_cve_reference(linked: Mapping[tuple[str, Any], list[tuple[Any, tuple[str, ...]]]], base_subject: Any, cve: Any) -> tuple[str, ...]:
    matched: set[str] = set()
    for predicate in ("vulnerability.id", "scanner.finding"):
        for value, refs in linked.get((predicate, base_subject), ()):
            if isinstance(value, Mapping):
                value = next((value[key] for key in ("vulnerability_id", "VulnerabilityID", "cve", "id") if key in value), None)
            if value == cve:
                matched.update(refs)
    return tuple(sorted(matched))


def decide(evidence_bundle: Mapping[str, Any], controls: Mapping[str, Any], *, authority=None) -> DecisionResult:
    """Select a unique applicable mechanism from an already validated bundle.

    The system must run the existing assembler readiness assessment after this decision.
    """
    if not isinstance(evidence_bundle, Mapping) or not isinstance(controls, Mapping):
        raise TypeError("evidence_bundle and controls must be mappings")
    subjects = {item["subject_id"]: item for item in evidence_bundle.get("identities", {}).get("subjects", ())}
    observations = []
    for record in evidence_bundle.get("observations", ()):
        if (isinstance(record, Mapping) and isinstance(record.get("subject_proposal"), Mapping)
                and record["subject_proposal"].get("subject_kind") in {"component", "component_instance"}):
            subject = _resolve_proposal_subject(record["subject_proposal"], subjects)
            record = {key: value for key, value in record.items() if key != "subject_proposal"}
            record["subject_ref"] = subject
        observations.append(record)
    found, conflicting, conflict_refs, linked = _records({**evidence_bundle, "observations": observations})
    for relation in resolve_evidence(evidence_bundle, authority=authority).relations("finding.affects"):
        finding = relation["subject"]["identity_id"]
        component = relation["object"]["identity_id"]
        if not linked.get(("component.name", component)):
            continue
        for value, refs in linked.get(("vulnerability.id", finding), ()):
            linked[("vulnerability.id", component)].append((value, tuple(sorted(set(refs) | set(relation["evidence_reference_ids"])))))

    def result(status: str, reason: str, *, refs: tuple[str, ...] = (), missing: tuple[str, ...] = (), rules: tuple[str, ...] = (), alternatives: tuple[DecisionAlternative, ...] = (), strategy: str | None = None) -> DecisionResult:
        return DecisionResult("viper", PROFILE_VERSION, strategy, None, status, reason, refs, missing, rules, alternatives)

    if conflicting:
        return result("CONFLICTING_EVIDENCE", "Relevant evidence records disagree or are marked conflicting.", refs=conflict_refs)
    common = ("vulnerability.id", "component.name")
    absent = tuple(name for name in common if not _first(found, name))
    if absent:
        return result("INSUFFICIENT_EVIDENCE", "Target vulnerability and component identity are required for applicability.", missing=absent)
    if len({repr(value) for value, _ in found["vulnerability.id"]}) != 1 or len({repr(value) for value, _ in found["component.name"]}) != 1:
        return result("INSUFFICIENT_EVIDENCE", "The target vulnerability and component must identify one scoped case.", missing=("single vulnerability and component scope",))

    candidates: list[DecisionAlternative] = []
    unsupported: list[DecisionAlternative] = []
    component_ids = {item["subject_id"] for item in evidence_bundle.get("identities", {}).get("subjects", ()) if item.get("subject_kind") in {"component", "component_instance"}}
    groups = component_identity_groups(evidence_bundle, component_ids)
    representatives = collapse_component_evidence(linked, groups)
    component_subjects = sorted({representatives[key] for key, members in groups.items()
                                 if any(linked.get(("component.name", member)) and linked.get(("vulnerability.id", member)) for member in members)}, key=str)
    if len(component_subjects) != 1:
        return result("INSUFFICIENT_EVIDENCE", "Exactly one affected component must be linked to the vulnerability within the requested target.", missing=("target vulnerability and component binding",))
    for package_subject in component_subjects:
        if not linked.get(("package.installed_version", package_subject)) or not linked.get(("package.manager", package_subject)):
            continue
        manager = linked[("package.manager", package_subject)][0][0]
        refs = tuple(sorted({ref for predicate in (*common, "package.installed_version", "package.manager") for _, values in linked.get((predicate, package_subject), ()) for ref in values}))
        route = DecisionAlternative("PACKAGE_CHANGE", None, "Affected component has package ownership and an identified package manager.", refs, "VIPER-PACKAGE-01")
        (candidates if str(manager).lower() in _OS_MANAGERS else unsupported).append(route)

    for dependency_subject in component_subjects:
        if not linked.get(("component.purl", dependency_subject)):
            continue
        sources = linked.get(("source.path", dependency_subject), ())
        graph_refs = {
            ref for (predicate, parent), entries in linked.items() if predicate == "dependency.graph"
            for edge, evidence_refs in entries
            if isinstance(edge, Mapping) and edge.get("from_ref") == parent and edge.get("to_ref") == dependency_subject
            and edge.get("relationship") in {"direct", "transitive"}
            and (edge.get("declared_dependency_ref") == dependency_subject or edge.get("resolved_dependency_ref") == dependency_subject)
            and (edge.get("declaration_source") or edge.get("resolution_source"))
            for ref in evidence_refs
        }
        if not sources and not graph_refs:
            continue
        refs = tuple(sorted({ref for predicate in (*common, "component.purl", "source.path") for _, values in linked.get((predicate, dependency_subject), ()) for ref in values} | graph_refs))
        name = PurePosixPath(str(sources[0][0])).name.lower() if sources else None
        purl = str(linked[("component.purl", dependency_subject)][0][0])
        if name in _MANIFESTS and not purl.startswith(_MANIFESTS[name]):
            return result("CONFLICTING_EVIDENCE", "Dependency manifest and affected component ecosystem disagree.", refs=refs)
        supported = name in _MANIFESTS if sources else any(purl.startswith(prefix) for prefix in _MANIFESTS.values())
        route = DecisionAlternative("DEPENDENCY_CHANGE", None, "Affected component is linked to a dependency declaration or resolution edge.", refs, "VIPER-DEPENDENCY-01")
        (candidates if supported else unsupported).append(route)

    for subject in component_subjects:
        if not linked.get(("component.location", subject)):
            continue
        artifact_context = any(linked.get((predicate, subject)) for predicate in ("artifact.media_type", "artifact.url", "artifact.digest"))
        if artifact_context:
            refs = tuple(sorted({ref for predicate in (*common, "component.location", "component.purl", "artifact.media_type", "artifact.url", "artifact.digest") for _, values in linked.get((predicate, subject), ()) for ref in values}))
            candidates.append(DecisionAlternative("ARTIFACT_REPLACEMENT", None, "Affected component has an exact location and artifact context.", refs, "VIPER-ARTIFACT-01"))

    target = evidence_bundle.get("request", {}).get("target_reference", {}).get("requested_reference")
    facts = evidence_bundle.get("fact_registry", {}).get("facts", ())
    base_evidence: set[str] = set()
    base_subjects = {
        item["subject_id"] for item in evidence_bundle.get("identities", {}).get("subjects", ())
        if isinstance(item, Mapping) and item.get("subject_kind") == "image"
        and isinstance(item.get("attributes"), Mapping)
        and item["attributes"].get("role") == "base"
        and item["attributes"].get("parent_target_reference") == target
    }
    for record in (*facts, *evidence_bundle.get("observations", ())):
        if not isinstance(record, Mapping) or record.get("predicate") != "target.image.reference":
            continue
        if _subject(record) not in base_subjects:
            continue
        base_ref = _value(record)
        if not base_ref or base_ref == target:
            continue
        refs = tuple(ref for value, evidence_refs in linked.get(("target.image.reference", _subject(record)), ()) if value == base_ref for ref in evidence_refs)
        inherited = _base_cve_reference(linked, _subject(record), _first(found, "vulnerability.id"))
        if refs and inherited:
            base_evidence.update((*refs, *inherited))
    dockerfile = evidence_bundle.get("request", {}).get("target_reference", {}).get("dockerfile_ref")
    if base_evidence and dockerfile and dockerfile in (value for value, _ in found.get("dockerfile.path", ())):
        candidates.append(DecisionAlternative("BASE_IMAGE_CHANGE", None, "The target CVE is evidenced on a distinct base image with a Dockerfile path.", tuple(sorted(base_evidence | set(_refs(found, *common, "dockerfile.path")))), "VIPER-BASE-01"))

    requested_values = [controls[key] for key in ("fix_strategy", "FIX_STRATEGY", "strategy") if key in controls and controls[key] not in (None, "UNSPECIFIED", "UNKNOWN", "")]
    if any(not isinstance(value, str) for value in requested_values):
        return result("CONTROL_CONFLICT", "Caller strategy control must be a string.")
    requests = set(requested_values)
    if len(requests) > 1:
        return result("CONTROL_CONFLICT", "Caller strategy controls disagree.")
    requested = next(iter(requests), None)
    if requested is not None:
        if requested not in {name for _, name in _RULES}:
            return result("CONTROL_CONFLICT", "Caller strategy is unsupported by the VIPER profile.")
        matching = [route for route in candidates if route.research_strategy_id == requested]
        if not matching:
            return result("CONTROL_CONFLICT", "Caller strategy is not supported by current applicability evidence.", refs=tuple(sorted({ref for route in candidates for ref in route.evidence_references})), missing=(str(requested),))
        candidates = [route for route in candidates if route.research_strategy_id == requested]
        unsupported = [route for route in unsupported if route.research_strategy_id == requested]

    if len(candidates) + len(unsupported) > 1:
        routes = candidates + unsupported
        return result("MULTIPLE_ALTERNATIVES", "Multiple independently applicable mechanisms remain; no priority is defined.", refs=tuple(sorted({ref for route in routes for ref in route.evidence_references})), rules=tuple(route.applied_rule_id for route in routes), alternatives=tuple(routes))
    if candidates:
        route = candidates[0]
        execution_prerequisites = ()
        if route.research_strategy_id == "PACKAGE_CHANGE" and str(_first(found, "package.manager")).lower() == "dpkg":
            execution_prerequisites = ("apt/repository metadata or package transaction evidence",)
            reason = route.reason + " dpkg proves system-package ownership only; apt, repository, and transaction readiness remain unverified."
        else:
            reason = route.reason
        return result("SELECTED", reason, refs=route.evidence_references, missing=execution_prerequisites,
                      rules=(route.applied_rule_id,), strategy=route.research_strategy_id)
    if unsupported:
        return result("UNSUPPORTED_MECHANISM", "Applicable research strategy lacks a validated VIPER execution mechanism.", refs=tuple(sorted({ref for route in unsupported for ref in route.evidence_references})), rules=tuple(route.applied_rule_id for route in unsupported), alternatives=tuple(unsupported), strategy=unsupported[0].research_strategy_id)
    return result("INSUFFICIENT_EVIDENCE", "No mechanism is established by the available evidence; applicability remains unresolved.", missing=("package ownership or dependency manifest or artifact context or base build context",))
