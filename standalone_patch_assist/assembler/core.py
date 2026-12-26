"""Deterministic, evidence-preserving PATCH_PROMPT_INPUT assembler.

This module intentionally accepts a mapping instead of importing the Evidence
Collector.  The collector contract is the boundary: the assembler consumes a
validated bundle and never mutates it or makes a remediation decision.
"""

from __future__ import annotations

from collections import defaultdict
from copy import deepcopy
import json
import re
from typing import Any, Iterable, Mapping

from packageurl import PackageURL
from ..strategy_config import STRATEGIES


APPROVED_STRATEGIES = (
    "PACKAGE_CHANGE",
    "DEPENDENCY_CHANGE",
    "ARTIFACT_REPLACEMENT",
    "BASE_IMAGE_CHANGE",
    "UNIVERSAL_STRATEGY",
)

INPUT_GROUPS = (
    ("01", "vulnerability_information"),
    ("02", "component_information"),
    ("03", "environment_information"),
    ("04", "package_management_information"),
    ("05", "dependency_information"),
    ("06", "artifact_information"),
    ("07", "build_information"),
    ("08", "runtime_information"),
    ("09", "image_information"),
    ("10", "remediation_controls"),
    ("11", "evidence"),
    ("12", "constraints"),
    ("13", "supporting_patch_actions"),
    ("14", "output_requirements"),
)

_PREDICATE_GROUPS = {
    "vulnerability.id": "vulnerability_information",
    "vulnerability.affected_range": "vulnerability_information",
    "vulnerability.fixed_version": "vulnerability_information",
    "scanner.finding": "vulnerability_information",
    "component.ecosystem": "component_information",
    "component.namespace": "component_information",
    "component.name": "component_information",
    "component.version": "component_information",
    "component.purl": "component_information",
    "component.location": "component_information",
    "target.os.name": "environment_information",
    "target.os.version": "environment_information",
    "target.architecture": ("environment_information", "image_information"),
    "container.identifier": "environment_information",
    "package.installed_version": "package_management_information",
    "package.available_version": "package_management_information",
    "package.repository": "package_management_information",
    "package.manager": "package_management_information",
    "repository.url": "package_management_information",
    "repository.distribution": "package_management_information",
    "repository.channel": "package_management_information",
    "repository.version_available": "package_management_information",
    "repository.package_available": "package_management_information",
    "dependency.name": "dependency_information",
    "dependency.version": "dependency_information",
    "dependency.constraint": "dependency_information",
    "dependency.graph": "dependency_information",
    "artifact.url": "artifact_information",
    "artifact.digest": "artifact_information",
    "artifact.signature": "artifact_information",
    "artifact.media_type": "artifact_information",
    "source.path": "build_information",
    "source.commit": "build_information",
    "source.release": "build_information",
    "source.checksum": "build_information",
    "source.modified_at": "build_information",
    "build.command": "build_information",
    "build.result": "build_information",
    "dockerfile.path": "build_information",
    "runtime.process": "runtime_information",
    "runtime.library": "runtime_information",
    "runtime.endpoint": "runtime_information",
    "runtime.version": "runtime_information",
    "target.identity": "image_information",
    "target.image.reference": "image_information",
    "target.image.digest": "image_information",
    "policy.constraint": "constraints",
    "collection.completeness": "evidence",
    "collection.freshness": "evidence",
}

_VERSION_PREDICATES = {
    "component.version",
    "dependency.version",
    "package.installed_version",
    "package.available_version",
    "repository.version_available",
}
_INSTALLED_VERSION_PREDICATES = {
    "component.version",
    "package.installed_version",
}
_CANDIDATE_VERSION_PREDICATES = {
    "package.available_version",
    "repository.version_available",
}
_INSTALLED_COMPONENT_PREDICATES = {
    "component.ecosystem",
    "component.namespace",
    "component.name",
    "component.version",
    "component.purl",
    "component.location",
    "package.installed_version",
}
_ECOSYSTEM_ALIASES = {
    "deb": "debian",
    "dpkg": "debian",
    "apk": "alpine",
    "rpm": "redhat",
}
_FIXED_VERSION_PREDICATE = "vulnerability.fixed_version"

_GROUP_BY_NAME = dict(INPUT_GROUPS)

# A field is a predicate plus a semantic label.  Requirements are deliberately
# evidence-oriented; they do not imply that any one strategy should be chosen.
_STRATEGY_REQUIREMENTS = {key: tuple(map(tuple, value["readiness"]["required"])) for key, value in STRATEGIES.items()}
_STRATEGY_OPTIONAL_REQUIREMENTS = {key: tuple(map(tuple, value["readiness"]["optional"])) for key, value in STRATEGIES.items()}

_CONTROL_ALIASES = {
    "FIX_STRATEGY": "fix_strategy",
    "fix_strategy": "fix_strategy",
    "strategy": "fix_strategy",
    "COMPONENT_ORIGIN": "component_origin",
    "component_origin": "component_origin",
    "FIX_SOURCE": "fix_source",
    "fix_source": "fix_source",
    "FIX_SELECTION_POLICY": "fix_selection_policy",
    "fix_selection_policy": "fix_selection_policy",
}


class PatchInputAssembler:
    """Assemble a validated EvidenceBundle into a stable input mapping."""

    def assemble(
        self,
        evidence_bundle: Mapping[str, Any],
        controls: Mapping[str, Any] | None = None,
        *,
        strategy: str | None = None,
        user_controls: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(evidence_bundle, Mapping):
            raise TypeError("evidence_bundle must be a mapping")
        if controls is not None and user_controls is not None:
            raise TypeError("provide controls or user_controls, not both")
        controls = user_controls if user_controls is not None else controls
        if controls is not None and not isinstance(controls, Mapping):
            raise TypeError("controls must be a mapping or None")
        if strategy is not None and strategy not in APPROVED_STRATEGIES:
            raise ValueError(f"unsupported strategy: {strategy}")

        bundle = deepcopy(dict(evidence_bundle))
        facts = _records(bundle.get("fact_registry", {}).get("facts", ()))
        observations = _records(bundle.get("observations", ()))
        references = _index(bundle.get("evidence_references", ()), "evidence_reference_id")
        sources = _index(bundle.get("sources", ()), "source_identity_id")
        acquisitions = _index(bundle.get("acquisitions", ()), "acquisition_event_id")
        snapshots = _index(bundle.get("snapshots", ()), "snapshot_identity_id")
        contents = _index(bundle.get("contents", ()), "content_identity_id")
        identities = bundle.get("identities", {})
        subjects = _index(identities.get("subjects", ()), "subject_id") if isinstance(identities, Mapping) else {}
        candidates = _records(identities.get("candidates", ())) if isinstance(identities, Mapping) else []
        resources = _records(identities.get("resources", ())) if isinstance(identities, Mapping) else []
        candidate_index = _index(candidates, "candidate_id")
        resource_index = _index(resources, "resource_id")

        evidence_records = _fact_records(
            facts, observations, references, subjects, sources, acquisitions, snapshots, contents,
            candidates=candidate_index, resources=resource_index,
        )
        _apply_structured_image_metadata(
            evidence_records,
            bundle,
            subjects,
            target_subject_id=_request_target_id(bundle),
        )
        _assign_image_roles(evidence_records, bundle, target_subject_id=_request_target_id(bundle))
        by_predicate: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for record in evidence_records:
            if _include_in_installed_view(record):
                by_predicate[record["predicate"]].append(record)

        normalized_controls = _normalize_controls(controls or {})
        groups = {
            name: _empty_group(number, name)
            for number, name in INPUT_GROUPS
        }
        for record in evidence_records:
            if not _include_in_installed_view(record):
                continue
            group_names = _PREDICATE_GROUPS.get(record["predicate"], "evidence")
            if isinstance(group_names, str):
                group_names = (group_names,)
            for group_name in group_names:
                group = groups[group_name]
                field = group["fields"].setdefault(record["predicate"], _empty_field(record["predicate"]))
                field["records"].append(record)

        _finalize_evidence_groups(groups, by_predicate)
        _apply_controls(groups["remediation_controls"], normalized_controls)
        _apply_structural_groups(groups, bundle, candidates, resources, evidence_records)
        normalization = _normalization_view(bundle, evidence_records, candidates, resources)
        request_target = bundle.get("request", {}).get("target", {}) if isinstance(bundle.get("request"), Mapping) else {}
        target_subject_id = request_target.get("identity_id") if isinstance(request_target, Mapping) else None

        readiness = {
            name: _readiness_for_strategy(name, by_predicate, evidence_records, groups, candidates)
            for name in APPROVED_STRATEGIES
        }
        output = {
            "schema": "kalama.patch-assist-input/v1",
            "input_type": "PATCH_PROMPT_INPUT",
            "bundle_id": bundle.get("bundle_id"),
            "bundle_contract_version": bundle.get("contract_version"),
            "collection_status": bundle.get("collection_status"),
            "subject_identities": _relevant_identities(evidence_records, subjects, candidates, resources, target_subject_id=target_subject_id),
            "identity_projection": _identity_projection(evidence_records, subjects, candidates, resources),
            "groups": groups,
            "normalization": normalization,
            "remediation_controls": normalized_controls,
            "evidence_gaps": _evidence_gaps(groups),
            "prompt_readiness": {
                "selected_strategy": strategy,
                "strategies": readiness,
            },
        }
        controlled_strategy = normalized_controls.get("fix_strategy")
        if controlled_strategy is not None and controlled_strategy not in APPROVED_STRATEGIES:
            output["remediation_controls"]["issues"] = ["unsupported_fix_strategy"]
            output["prompt_readiness"]["control_issues"] = ["unsupported_fix_strategy"]
        if strategy is not None:
            output["prompt_readiness"]["status"] = readiness[strategy]["status"]
            output["prompt_readiness"]["ready"] = readiness[strategy]["ready"]
            if controlled_strategy is not None and controlled_strategy != strategy:
                output["prompt_readiness"]["status"] = "INFORMATION_REQUIRED"
                output["prompt_readiness"]["ready"] = False
                output["prompt_readiness"]["control_conflict"] = {
                    "control": controlled_strategy,
                    "requested_strategy": strategy,
                }
        else:
            output["prompt_readiness"]["status"] = "STRATEGY_REQUIRED"
            output["prompt_readiness"]["ready"] = False
            if controlled_strategy is not None and controlled_strategy not in APPROVED_STRATEGIES:
                output["prompt_readiness"]["status"] = "INFORMATION_REQUIRED"
        return output


def assemble_patch_prompt_input(
    evidence_bundle: Mapping[str, Any],
    controls: Mapping[str, Any] | None = None,
    *,
    strategy: str | None = None,
    user_controls: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Functional façade for :class:`PatchInputAssembler`."""

    return PatchInputAssembler().assemble(
        evidence_bundle, controls, strategy=strategy, user_controls=user_controls
    )


def _records(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, (list, tuple)):
        return []
    return [deepcopy(dict(item)) for item in value if isinstance(item, Mapping)]


def _index(records: Any, key: str) -> dict[Any, dict[str, Any]]:
    return {
        item.get(key): deepcopy(item)
        for item in _records(records)
        if item.get(key) is not None
    }


def _fact_records(
    facts: Iterable[Mapping[str, Any]],
    observations: Iterable[Mapping[str, Any]],
    references: Mapping[Any, Mapping[str, Any]],
    subjects: Mapping[Any, Mapping[str, Any]],
    sources: Mapping[Any, Mapping[str, Any]],
    acquisitions: Mapping[Any, Mapping[str, Any]],
    snapshots: Mapping[Any, Mapping[str, Any]],
    contents: Mapping[Any, Mapping[str, Any]],
    *,
    candidates: Mapping[Any, Mapping[str, Any]] | None = None,
    resources: Mapping[Any, Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    candidates = candidates or {}
    resources = resources or {}
    record_number = 0
    for kind, items in (("fact", facts), ("observation", observations)):
        for item in items:
            record_number += 1
            predicate = item.get("predicate")
            if not isinstance(predicate, str):
                continue
            reference_ids = item.get("evidence_reference_ids", item.get("evidence_references", ()))
            reference_ids = [value for value in reference_ids if value in references]
            provenance = []
            for reference_id in reference_ids:
                reference = references[reference_id]
                provenance.append({
                    "evidence_reference": deepcopy(reference),
                    "source": deepcopy(sources.get(reference.get("source_identity_id"))),
                    "acquisition": deepcopy(acquisitions.get(reference.get("acquisition_event_id"))),
                    "snapshot": deepcopy(snapshots.get(reference.get("snapshot_identity_id"))),
                    "content": deepcopy(contents.get(reference.get("content_identity_id"))),
                })
            subject_ref = item.get("subject", {}).get("identity_id") if isinstance(item.get("subject"), Mapping) else item.get("subject_ref")
            subject_proposal = item.get("subject_proposal")
            proposal_kind = subject_proposal.get("subject_kind") if isinstance(subject_proposal, Mapping) else None
            if subject_ref is None and isinstance(subject_proposal, Mapping):
                subject_ref = _resolve_proposal_subject(subject_proposal, subjects, candidates, resources)
            if subject_ref is None:
                subject_ref = _proposal_ref(subject_proposal, kind, record_number)
            subject_identity = (
                subjects.get(subject_ref)
                or candidates.get(subject_ref)
                or resources.get(subject_ref)
            )
            if subject_identity is None and isinstance(subject_proposal, Mapping):
                subject_identity = _proposal_identity(subject_proposal, reference_ids, subject_ref=subject_ref)
            identity_role = _identity_role(
                subject_ref,
                subject_identity,
                proposal_kind=proposal_kind,
                candidates=candidates,
                resources=resources,
            )
            record = {
                "record_type": kind,
                "record_id": item.get("fact_id", item.get("observation_id")),
                "predicate": predicate,
                "value": deepcopy(item.get("value")),
                "fact_state": item.get("status", "UNKNOWN"),
                "verification": deepcopy(item.get("verification")),
                "subject_ref": subject_ref,
                "subject_identity": deepcopy(subject_identity),
                "identity_role": identity_role,
                "subject_proposal": deepcopy(subject_proposal),
                "evidence_reference_ids": list(dict.fromkeys(reference_ids)),
                "evidence_references": [deepcopy(references[ref]) for ref in reference_ids],
                "provenance": provenance,
                "origin_attempt_id": item.get("origin_attempt_id"),
                "observed_at": item.get("observed_at"),
                "notes": item.get("notes"),
                "derived_from_fact_ids": deepcopy(item.get("derived_from_fact_ids", ())),
            }
            _normalize_record(record)
            records.append(record)
    return sorted(records, key=lambda item: (
        item["predicate"], item["record_type"], str(item.get("record_id")),
    ))


def _record_sort_key(record: Mapping[str, Any]) -> tuple[str, str, str, str]:
    """Sort normalized records without depending on input/container order."""

    return (
        str(record.get("predicate", "")),
        str(record.get("record_type", "")),
        str(record.get("record_id", "")),
        _canonical(record.get("normalized", record.get("value"))),
    )


def _normalize_record(record: dict[str, Any]) -> None:
    """Attach a lossless, deterministic normalized view to one evidence record."""

    original = deepcopy(record.get("value"))
    normalized, derivation = _normalized_value(record["predicate"], original, record)
    record["original"] = original
    record["normalized"] = normalized
    record["derivation"] = derivation
    role = _version_role(record["predicate"], record)
    if role is not None:
        record["version_role"] = role


def _normalized_value(
    predicate: str,
    original: Any,
    record: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    value, input_type = _unwrap_typed_value(original)
    provenance = deepcopy(record.get("provenance", ()))
    source = {
        "source_record_id": record.get("record_id"),
        "source_predicate": predicate,
    }

    if predicate == "component.purl":
        if isinstance(value, str) and value:
            try:
                parsed = PackageURL.from_string(value)
            except (TypeError, ValueError) as exc:
                derivation = {
                    "kind": "NORMALIZED",
                    "rule": "parse_purl",
                    "status": "INVALID",
                    "error": type(exc).__name__,
                    **source,
                }
                return _normalized(
                    "purl", value, original, provenance, derivation, status="INVALID"
                ), derivation
            normalized = _normalized(
                "purl",
                parsed.to_string(),
                original,
                provenance,
                {"kind": "DERIVED", "rule": "parse_purl", **source},
                ecosystem=parsed.type,
                namespace=parsed.namespace,
                name=parsed.name,
                version=parsed.version,
            )
            return normalized, normalized["derivation"]
        derivation = {"kind": "NORMALIZED", "rule": "parse_purl", "status": "MISSING", **source}
        return _normalized("purl", value, original, provenance, derivation, status="MISSING"), derivation

    if predicate == _FIXED_VERSION_PREDICATE:
        versions = _version_items(value)
        derivation = {"kind": "DERIVED", "rule": "fixed_version_collection", **source}
        return _normalized(
            "version_collection", versions, original, provenance, derivation
        ), derivation

    if predicate in _VERSION_PREDICATES:
        derivation = {"kind": "NORMALIZED", "rule": "typed_version", **source}
        return _normalized("version", value, original, provenance, derivation), derivation

    value_type = {
        "component.ecosystem": "ecosystem",
        "component.namespace": "package_namespace",
        "component.name": "package_name",
        "scanner.finding": "scanner_finding",
        "artifact.media_type": "artifact_format",
        "target.os.name": "os_distribution_name",
        "target.os.version": "os_distribution_version",
    }.get(predicate, input_type or "value")
    normalized_value = value.strip().casefold() if predicate == "component.ecosystem" and isinstance(value, str) else value
    if predicate == "component.ecosystem" and isinstance(normalized_value, str):
        normalized_value = _ECOSYSTEM_ALIASES.get(normalized_value, normalized_value)
    if predicate == "artifact.media_type" and isinstance(value, str):
        normalized_value = value.strip().casefold()
    derivation = {"kind": "NORMALIZED", "rule": "typed_value", **source}
    return _normalized(value_type, normalized_value, original, provenance, derivation), derivation


def _normalized(
    value_type: str,
    value: Any,
    original: Any,
    provenance: Any,
    derivation: Mapping[str, Any],
    **extra: Any,
) -> dict[str, Any]:
    result = {
        "value_type": value_type,
        "value": deepcopy(value),
        "original": deepcopy(original),
        "provenance": deepcopy(provenance),
        "derivation": deepcopy(dict(derivation)),
    }
    result.update({key: deepcopy(item) for key, item in extra.items()})
    return result


def _unwrap_typed_value(value: Any) -> tuple[Any, str | None]:
    if isinstance(value, Mapping) and "value_type" in value and "value" in value:
        return deepcopy(value["value"]), str(value["value_type"])
    return deepcopy(value), None


def _version_items(value: Any) -> list[dict[str, str]]:
    raw_items = value if isinstance(value, (list, tuple)) else [value]
    versions: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in raw_items:
        item, _ = _unwrap_typed_value(item)
        if not isinstance(item, str):
            continue
        for version in re.split(r"[,;\n]", item):
            version = version.strip()
            if version and version not in seen:
                seen.add(version)
                versions.append({"value_type": "version", "value": version})
    return versions


def _version_role(predicate: str, record: Mapping[str, Any] | None = None) -> str | None:
    if record is not None and record.get("identity_role") == "candidate" and predicate in _VERSION_PREDICATES:
        return "candidate"
    if record is not None and record.get("identity_role") == "resource" and predicate in _VERSION_PREDICATES:
        return "resource"
    if predicate in _INSTALLED_VERSION_PREDICATES:
        return "installed"
    if predicate in _CANDIDATE_VERSION_PREDICATES:
        return "candidate"
    return None


def _semantic_value(record: Mapping[str, Any]) -> Any:
    normalized = record.get("normalized")
    if isinstance(normalized, Mapping) and "value_type" in normalized and "value" in normalized:
        value = {"value_type": normalized["value_type"], "value": deepcopy(normalized["value"])}
        for key in ("ecosystem", "namespace", "name", "version"):
            if key in normalized:
                value[key] = deepcopy(normalized[key])
        return value
    return deepcopy(record.get("value"))


def _normalized_projection(record: Mapping[str, Any]) -> Any:
    normalized = record.get("normalized")
    if not isinstance(normalized, Mapping):
        return deepcopy(record.get("value"))
    if normalized.get("value_type") == "purl":
        return {
            "purl": deepcopy(normalized.get("value")),
            "ecosystem": deepcopy(normalized.get("ecosystem")),
            "namespace": deepcopy(normalized.get("namespace")),
            "name": deepcopy(normalized.get("name")),
            "version": deepcopy(normalized.get("version")),
        }
    return deepcopy(normalized.get("value"))


def _version_entries(records: Iterable[Mapping[str, Any]], *, fixed: bool = False) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for record in records:
        normalized = record.get("normalized")
        if not isinstance(normalized, Mapping):
            continue
        values = normalized.get("value") if normalized.get("value_type") == "version_collection" else [
            {"value_type": "version", "value": normalized.get("value")}
        ]
        for value in values:
            if not isinstance(value, Mapping) or value.get("value_type") != "version":
                continue
            entries.append({
                "value_type": "version",
                "value": value.get("value"),
                "role": "fixed_candidate" if fixed else record.get("version_role"),
                "source_record_id": record.get("record_id"),
                "original": deepcopy(record.get("original")),
                "provenance": deepcopy(record.get("provenance", ())),
                "derivation": deepcopy(record.get("derivation")),
            })
    return _unique_values(entries)


def _scanner_context(bundle: Mapping[str, Any]) -> dict[str, Any]:
    request = bundle.get("request")
    scanner = request.get("scanner") if isinstance(request, Mapping) else None
    sources = [
        {
            "source_identity_id": source.get("source_identity_id"),
            "authority": source.get("authority"),
            "provider_name": source.get("provider_name"),
            "provider_version": source.get("provider_version"),
        }
        for source in _records(bundle.get("sources", ()))
        if str(source.get("source_type", "")).casefold() == "scanner"
    ]
    if isinstance(scanner, Mapping):
        return {
            "original": deepcopy(dict(scanner)),
            "context": deepcopy(dict(scanner)),
            "sources": sources,
            "derivation": {"kind": "OBSERVED", "rule": "bundle_request_scanner"},
        }
    return {
        "original": None,
        "context": {},
        "sources": sources,
        "derivation": {"kind": "UNKNOWN", "rule": "scanner_context_missing"},
    }


def _normalization_view(
    bundle: Mapping[str, Any],
    records: Iterable[Mapping[str, Any]],
    candidates: Iterable[Mapping[str, Any]],
    resources: Iterable[Mapping[str, Any]],
) -> dict[str, Any]:
    records = list(records)
    by_predicate: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for record in records:
        by_predicate[str(record.get("predicate"))].append(record)
    return {
        "component": {
            "ecosystem": [
                deepcopy(item.get("normalized"))
                for item in by_predicate.get("component.ecosystem", ())
                if _include_in_installed_view(item)
            ],
            "purls": [
                deepcopy(item.get("normalized"))
                for item in by_predicate.get("component.purl", ())
                if _include_in_installed_view(item)
            ],
            "versions": {
                "installed": _version_entries(item for item in records if item.get("version_role") == "installed"),
                "candidate": _version_entries(item for item in records if item.get("version_role") == "candidate"),
                "fixed": _version_entries(by_predicate.get(_FIXED_VERSION_PREDICATE, ()), fixed=True),
            },
        },
        "scanner": {
            **_scanner_context(bundle),
            "findings": [deepcopy(item.get("normalized")) for item in by_predicate.get("scanner.finding", ())],
        },
        "artifact": {
            "formats": [deepcopy(item.get("normalized")) for item in by_predicate.get("artifact.media_type", ())],
            "resource_formats": [
                {
                    "value_type": "artifact_format",
                    "value": resource.get("media_type"),
                    "original": deepcopy(resource),
                    "provenance": [],
                    "derivation": {"kind": "OBSERVED", "rule": "resource_media_type", "resource_id": resource.get("resource_id")},
                }
                for resource in resources
                if resource.get("media_type") is not None
            ],
        },
        "environment": {
            "os_distribution": {
                "name": [deepcopy(item.get("normalized")) for item in by_predicate.get("target.os.name", ())],
                "version": [deepcopy(item.get("normalized")) for item in by_predicate.get("target.os.version", ())],
            },
        },
        "dependency": {
            "constraints": [deepcopy(item.get("normalized")) for item in by_predicate.get("dependency.constraint", ())],
            "names": [deepcopy(item.get("normalized")) for item in by_predicate.get("dependency.name", ())],
            "manifests": [deepcopy(item.get("normalized")) for item in by_predicate.get("source.path", ())],
        },
        "image": {
            "references": [
                {
                    "value": deepcopy(item.get("normalized")),
                    "image_role": item.get("image_role"),
                    "subject_ref": item.get("subject_ref"),
                    "original": deepcopy(item.get("original")),
                    "derivation": deepcopy(item.get("derivation")),
                }
                for item in by_predicate.get("target.image.reference", ())
            ],
            "digests": [deepcopy(item.get("normalized")) for item in by_predicate.get("target.image.digest", ())],
        },
        "candidates": [
            {
                "candidate_id": candidate.get("candidate_id"),
                "version": {
                    "value_type": "version",
                    "value": candidate.get("version"),
                    "role": "candidate",
                    "original": deepcopy(candidate),
                    "provenance": deepcopy(candidate.get("provenance", ())),
                    "derivation": {"kind": "OBSERVED", "rule": "candidate_identity_version", "candidate_id": candidate.get("candidate_id")},
                },
            }
            for candidate in candidates
            if candidate.get("version") is not None
        ],
    }


def _empty_group(number: str, name: str) -> dict[str, Any]:
    return {
        "group_number": number,
        "group_name": name,
        "status": "MISSING",
        "fields": {},
        "missing": [],
        "conflicts": [],
        "stale": [],
        "inapplicable": [],
    }


def _empty_field(predicate: str) -> dict[str, Any]:
    return {
        "predicate": predicate,
        "status": "PRESENT",
        "records": [],
        "values": [],
        "original_values": [],
        "normalized_values": [],
        "missing": False,
        "conflicting": False,
        "stale": False,
        "inapplicable": False,
    }


def _has_subject_conflict(records: Iterable[Mapping[str, Any]]) -> bool:
    """Treat differing values on distinct subjects as separate evidence."""

    values_by_subject: dict[str, set[str]] = defaultdict(set)
    for record in records:
        if record.get("fact_state") == "UNKNOWN":
            continue
        subject = record.get("subject_ref") or record.get("subject") or "unbound"
        values_by_subject[str(subject)].add(_canonical(_semantic_value(record)))
    return any(len(values) > 1 for values in values_by_subject.values())


def _finalize_evidence_groups(groups: dict[str, dict[str, Any]], by_predicate: Mapping[str, list[dict[str, Any]]]) -> None:
    for group in groups.values():
        issues: set[str] = set()
        for predicate, field in group["fields"].items():
            records = field["records"]
            normalized_values: list[Any] = []
            for record in records:
                normalized = record.get("normalized")
                if isinstance(normalized, Mapping) and normalized.get("value_type") == "version_collection":
                    normalized_values.extend(deepcopy(normalized.get("value", ())))
                else:
                    normalized_values.append(_normalized_projection(record))
            field["values"] = _unique_values(normalized_values)
            field["original_values"] = _unique_values(record.get("value") for record in records)
            field["normalized_values"] = [
                deepcopy(record.get("normalized")) for record in records if record.get("normalized") is not None
            ]
            field["conflicting"] = any(record.get("fact_state") == "CONFLICTING" for record in records) or _has_subject_conflict(records)
            field["stale"] = any(_is_stale(record) for record in records)
            field["inapplicable"] = bool(records) and all(_is_inapplicable(record) for record in records)
            field["missing"] = not records or all(record.get("fact_state") == "UNKNOWN" for record in records)
            if field["missing"]:
                field["status"] = "MISSING"
                group["missing"].append(predicate)
                issues.add("MISSING")
            elif field["conflicting"]:
                field["status"] = "CONFLICTING"
                group["conflicts"].append(predicate)
                issues.add("CONFLICTING")
            elif field["stale"]:
                field["status"] = "STALE"
                group["stale"].append(predicate)
                issues.add("STALE")
            elif field["inapplicable"]:
                field["status"] = "INAPPLICABLE"
                group["inapplicable"].append(predicate)
                issues.add("INAPPLICABLE")
            else:
                field["status"] = "PRESENT"
        if not group["fields"]:
            group["status"] = "MISSING"
        elif "CONFLICTING" in issues:
            group["status"] = "CONFLICTING"
        elif "STALE" in issues:
            group["status"] = "STALE"
        elif "MISSING" in issues:
            group["status"] = "PARTIAL"
        elif "INAPPLICABLE" in issues and len(issues) == 1:
            group["status"] = "INAPPLICABLE"
        else:
            group["status"] = "PRESENT"


def _apply_controls(group: dict[str, Any], controls: Mapping[str, Any]) -> None:
    group["fields"] = {}
    group["status"] = "PRESENT" if controls else "MISSING"
    for key, value in controls.items():
        group["fields"][key] = {
            "value": deepcopy(value),
            "origin": "USER_PROVIDED",
            "evidence_reference_ids": [],
        }


def _apply_structural_groups(
    groups: dict[str, dict[str, Any]],
    bundle: Mapping[str, Any],
    candidates: list[dict[str, Any]],
    resources: list[dict[str, Any]],
    evidence_records: Iterable[Mapping[str, Any]],
) -> None:
    evidence = groups["evidence"]
    evidence["bundle_metadata"] = {
        "bundle_id": bundle.get("bundle_id"),
        "collection_status": bundle.get("collection_status"),
        "error_count": len(_records(bundle.get("errors", ()))),
        "warning_count": len(_records(bundle.get("warnings", ()))),
        "source_count": len(_records(bundle.get("sources", ()))),
        "acquisition_count": len(_records(bundle.get("acquisitions", ()))),
        "snapshot_count": len(_records(bundle.get("snapshots", ()))),
    }
    evidence["errors"] = _records(bundle.get("errors", ()))
    evidence["warnings"] = _records(bundle.get("warnings", ()))
    actions = groups["supporting_patch_actions"]
    actions["candidate_identities"] = [
        candidate for candidate in candidates
        if candidate.get("candidate_type") in {"package", "dependency", "artifact", "base_image"}
    ]
    actions["resource_identities"] = resources
    actions["candidate_evidence"] = [
        deepcopy(dict(record))
        for record in evidence_records
        if record.get("identity_role") == "candidate"
    ]
    actions["resource_evidence"] = [
        deepcopy(dict(record))
        for record in evidence_records
        if record.get("identity_role") == "resource"
    ]
    output = groups["output_requirements"]
    output["requirements"] = {
        "strategy_must_be_explicit": True,
        "missing_and_conflicting_evidence_is_preserved": True,
        "execution_approval": "NOT_PROVIDED",
    }


def _evidence_gaps(groups: Mapping[str, Mapping[str, Any]]) -> dict[str, list[str]]:
    gaps = {"missing": [], "conflicting": [], "stale": [], "inapplicable": []}
    for name, group in groups.items():
        for issue in gaps:
            for field in group.get(issue, ()):
                gaps[issue].append(f"{name}.{field}")
    return {key: sorted(values) for key, values in gaps.items()}


def _normalize_controls(controls: Mapping[str, Any]) -> dict[str, Any]:
    normalized: dict[str, Any] = {}
    for key, value in controls.items():
        normalized[_CONTROL_ALIASES.get(key, key)] = deepcopy(value)
    return normalized


def _readiness_for_strategy(
    strategy: str,
    by_predicate: Mapping[str, list[dict[str, Any]]],
    records: Iterable[Mapping[str, Any]],
    groups: Mapping[str, Mapping[str, Any]],
    candidates: Iterable[Mapping[str, Any]],
) -> dict[str, Any]:
    def assess(requirements: Iterable[tuple[str, str]]) -> dict[str, list[str]]:
        assessment = {name: [] for name in ("missing", "conflicts", "stale", "inapplicable", "unverified")}
        for predicate, label in requirements:
            field_records = list(by_predicate.get(predicate, ()))
            if not field_records or all(record.get("fact_state") == "UNKNOWN" for record in field_records):
                assessment["missing"].append(label)
                continue
            if any(record.get("fact_state") == "CONFLICTING" for record in field_records) or _has_subject_conflict(field_records):
                assessment["conflicts"].append(label)
            if any(_is_stale(record) for record in field_records):
                assessment["stale"].append(label)
            if all(_is_inapplicable(record) for record in field_records):
                assessment["inapplicable"].append(label)
            if any(_has_failed_verification(record) for record in field_records):
                assessment["unverified"].append(label)
        return assessment

    required = assess(_STRATEGY_REQUIREMENTS[strategy])
    optional = assess(_STRATEGY_OPTIONAL_REQUIREMENTS.get(strategy, ()))
    if strategy == "BASE_IMAGE_CHANGE" and not any(
        candidate.get("candidate_type") == "base_image" for candidate in candidates
    ):
        optional["missing"].append("base image replacement candidate")

    blockers = [item for values in required.values() for item in values]
    optional_missing = optional["missing"]
    discoverable_terms = ("repository", "available", "package manager", "platform", "candidate", "dockerfile", "build context", "artifact location")
    missing_evidence = [
        {"item": item, "classification": "BLOCKING", "required_for": "GENERATION"}
        for values in required.values() for item in values
    ]
    missing_evidence.extend(
        {
            "item": item,
            "classification": "DISCOVERABLE_DURING_PREFLIGHT" if any(term in item.casefold() for term in discoverable_terms) else "SUPPORTING",
            "required_for": "OPTIONAL_CONTEXT",
        }
        for item in optional_missing
    )
    return {
        "strategy": strategy,
        "ready": not blockers,
        "status": "READY" if not blockers else "INFORMATION_REQUIRED",
        "required_fields": [label for _, label in _STRATEGY_REQUIREMENTS[strategy]],
        **required,
        "optional_missing": optional_missing,
        "optional_conflicts": optional["conflicts"],
        "optional_stale": optional["stale"],
        "optional_inapplicable": optional["inapplicable"],
        "optional_unverified": optional["unverified"],
        "generation_readiness": {"ready": not blockers, "status": "READY" if not blockers else "INFORMATION_REQUIRED", "blocking": list(blockers)},
        "execution_readiness": {"ready": False, "status": "HUMAN_APPROVAL_REQUIRED", "reason": "Prompt generation never executes or approves remediation scripts."},
        "missing_evidence": missing_evidence,
    }


def assess_profile_readiness(view: Mapping[str, Any], requirements: Mapping[str, Any], strategy_id: str) -> dict[str, Any]:
    """Evaluate Profile-owned evidence requirements against the assembled facts."""
    by_predicate: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for group in view.get("groups", {}).values():
        for predicate, field in group.get("fields", {}).items():
            by_predicate[predicate].extend(field.get("records", ()))

    def assess(items: Any) -> dict[str, list[str]]:
        result = {name: [] for name in ("missing", "conflicts", "stale", "inapplicable", "unverified")}
        if not isinstance(items, list):
            raise ValueError("Profile readiness requirements must be arrays")
        for item in items:
            if not isinstance(item, (list, tuple)) or len(item) != 2 or not all(isinstance(part, str) and part for part in item):
                raise ValueError("invalid Profile readiness requirement")
            predicate, label = item
            found = by_predicate.get(predicate, [])
            if not found or all(record.get("fact_state") == "UNKNOWN" for record in found):
                result["missing"].append(label)
                continue
            if any(record.get("fact_state") == "CONFLICTING" for record in found) or _has_subject_conflict(found):
                result["conflicts"].append(label)
            if any(_is_stale(record) for record in found):
                result["stale"].append(label)
            if all(_is_inapplicable(record) for record in found):
                result["inapplicable"].append(label)
            if any(_has_failed_verification(record) for record in found):
                result["unverified"].append(label)
        return result

    required = assess(requirements.get("required"))
    optional = assess(requirements.get("optional", []))
    blockers = [value for values in required.values() for value in values]
    optional_missing = optional["missing"]
    discoverable = ("repository", "available", "package manager", "platform", "candidate", "dockerfile", "build context", "artifact location")
    missing_evidence = [{"item": item, "classification": "BLOCKING", "required_for": "GENERATION"}
                        for values in required.values() for item in values]
    missing_evidence.extend({"item": item,
                             "classification": "DISCOVERABLE_DURING_PREFLIGHT" if any(term in item.casefold() for term in discoverable) else "SUPPORTING",
                             "required_for": "OPTIONAL_CONTEXT"} for item in optional_missing)
    ready = not blockers
    return {"strategy": strategy_id, "ready": ready, "status": "READY" if ready else "INFORMATION_REQUIRED",
            "required_fields": [item[1] for item in requirements["required"]], **required,
            **{"optional_" + key: values for key, values in optional.items()},
            "generation_readiness": {"ready": ready, "status": "READY" if ready else "INFORMATION_REQUIRED", "blocking": blockers},
            "execution_readiness": {"ready": False, "status": "HUMAN_APPROVAL_REQUIRED", "reason": "Prompt generation never executes or approves remediation scripts."},
            "missing_evidence": missing_evidence}


def _relevant_identities(
    records: Iterable[Mapping[str, Any]],
    subjects: Mapping[Any, Mapping[str, Any]],
    candidates: Iterable[Mapping[str, Any]],
    resources: Iterable[Mapping[str, Any]],
    *,
    target_subject_id: Any = None,
) -> dict[str, list[dict[str, Any]]]:
    subject_ids = {record.get("subject_ref") for record in records}
    if target_subject_id is not None:
        subject_ids.add(target_subject_id)
    candidate_ids = {item.get("candidate_id") for item in candidates}
    resource_ids = {item.get("resource_id") for item in resources}
    subject_values = [deepcopy(subjects[key]) for key in sorted(subject_ids, key=str) if key in subjects]
    candidate_values = [deepcopy(item) for item in candidates if item.get("candidate_id") in candidate_ids]
    resource_values = [deepcopy(item) for item in resources if item.get("resource_id") in resource_ids]
    for record in records:
        identity = record.get("subject_identity")
        role = record.get("identity_role")
        if not isinstance(identity, Mapping):
            continue
        if role == "candidate" and identity.get("candidate_id") not in candidate_ids:
            candidate_values.append(deepcopy(dict(identity)))
            candidate_ids.add(identity.get("candidate_id"))
        elif role == "resource" and identity.get("resource_id") not in resource_ids:
            resource_values.append(deepcopy(dict(identity)))
            resource_ids.add(identity.get("resource_id"))
        elif role == "installed" and identity.get("subject_id") not in subject_ids:
            subject_values.append(deepcopy(dict(identity)))
            subject_ids.add(identity.get("subject_id"))
    return {
        "subjects": subject_values,
        "target_subject_id": target_subject_id,
        "candidates": candidate_values,
        "resources": resource_values,
        "candidate_subjects": [deepcopy(item) for item in candidate_values],
        "resource_subjects": [deepcopy(item) for item in resource_values],
        "image_roles": _image_subjects(records, subject_values),
    }


def _request_target_id(bundle: Mapping[str, Any]) -> Any:
    request = bundle.get("request")
    target = request.get("target") if isinstance(request, Mapping) else None
    return target.get("identity_id") if isinstance(target, Mapping) else None


def _proposal_ref(proposal: Mapping[str, Any] | None, kind: str, number: int) -> str:
    if isinstance(proposal, Mapping):
        discovery_ref = proposal.get("discovery_ref")
        if isinstance(discovery_ref, str) and discovery_ref:
            return f"unbound:{str(proposal.get('subject_kind', kind)).lower()}:{discovery_ref}:{number}"
    return f"unresolved:{kind}:{number}"


def _proposal_identity(proposal: Mapping[str, Any], evidence_refs: Iterable[str], *, subject_ref: str) -> dict[str, Any]:
    raw_kind = str(proposal.get("subject_kind", proposal.get("subject_type", "resource"))).lower()
    kind = {"candidate": "CANDIDATE", "resource": "RESOURCE", "component": "COMPONENT_INSTANCE", "target": "IMAGE", "image": "IMAGE"}.get(raw_kind, raw_kind.upper())
    discovery_ref = proposal.get("discovery_ref")
    subject_id = subject_ref
    return {
        "subject_id": subject_id,
        "subject_kind": kind,
        "identity_state": "UNRESOLVED",
        "attributes": deepcopy(proposal.get("attributes", {})) if isinstance(proposal.get("attributes"), Mapping) else {},
        "display_name": discovery_ref or subject_id,
        "provenance_refs": sorted({str(item) for item in evidence_refs}) or [f"proposal:{subject_id}"],
    }


def _structured_image_os(subject: Mapping[str, Any] | None) -> dict[str, Any]:
    """Read OS metadata from an image identity without discarding raw facts."""

    if not isinstance(subject, Mapping):
        return {}
    identity_key = subject.get("identity_key")
    if not isinstance(identity_key, Mapping):
        identity_key = subject.get("canonical_attributes")
    if not isinstance(identity_key, Mapping):
        identity_key = subject.get("attributes")
    if not isinstance(identity_key, Mapping):
        return {}
    canonical = identity_key.get("canonical_form")
    if isinstance(canonical, str):
        try:
            canonical = json.loads(canonical)
        except json.JSONDecodeError:
            canonical = None
    if not isinstance(canonical, Mapping):
        canonical = identity_key
    os_value = canonical.get("os")
    if not isinstance(os_value, Mapping):
        return {}
    family = os_value.get("Family", os_value.get("family", os_value.get("distribution")))
    release = os_value.get("Name", os_value.get("name", os_value.get("release", os_value.get("version"))))
    result: dict[str, Any] = {}
    if isinstance(family, str) and family:
        result["target.os.name"] = family
    if isinstance(release, str) and release:
        result["target.os.version"] = release
    return result


def _apply_structured_image_metadata(
    records: list[dict[str, Any]],
    bundle: Mapping[str, Any],
    subjects: Mapping[Any, Mapping[str, Any]],
    *,
    target_subject_id: Any,
) -> None:
    """Project structured image OS metadata into typed OS fields.

    The scanner's raw ``target.os.name``/``target.os.version`` observations are
    retained in ``value``/``original``.  Their semantic value is derived from
    the registered target image identity, so a scanner release-only label does
    not become a false distribution or conflict.
    """

    target = subjects.get(target_subject_id) if target_subject_id is not None else None
    metadata = _structured_image_os(target)
    if not metadata:
        return
    target_refs = [
        record for record in records
        if record.get("predicate") == "target.image.reference"
        and record.get("subject_ref") == target_subject_id
    ]
    inherited_refs = sorted({
        str(reference)
        for record in target_refs
        for reference in record.get("evidence_reference_ids", ())
    })
    for predicate, value in metadata.items():
        # OS predicates in imported scanner output may be bound to the target
        # or emitted as global observations.  The registered target image is
        # the single semantic source; every raw observation is retained while
        # receiving the same normalized projection.
        matching = [record for record in records if record.get("predicate") == predicate]
        if not matching:
            source = target_refs[0] if target_refs else None
            derived = {
                "record_type": "derived",
                "record_id": f"derived:{target_subject_id}:{predicate}",
                "predicate": predicate,
                "value": deepcopy(value),
                "fact_state": "DERIVED",
                "verification": deepcopy(source.get("verification")) if source else None,
                "subject_ref": target_subject_id,
                "subject_identity": deepcopy(target),
                "identity_role": "installed",
                "subject_proposal": None,
                "evidence_reference_ids": inherited_refs,
                "evidence_references": deepcopy(source.get("evidence_references", ())) if source else [],
                "provenance": deepcopy(source.get("provenance", ())) if source else [],
                "derivation": {
                    "kind": "DERIVED",
                    "rule": "image_identity_os_metadata",
                    "source_identity_id": target_subject_id,
                    "source_field": "os.Family" if predicate == "target.os.name" else "os.Name",
                },
            }
            _normalize_record(derived)
            derived["derivation"] = {
                "kind": "DERIVED",
                "rule": "image_identity_os_metadata",
                "source_identity_id": target_subject_id,
                "source_field": "os.Family" if predicate == "target.os.name" else "os.Name",
            }
            derived["normalized"]["derivation"] = deepcopy(derived["derivation"])
            records.append(derived)
            continue
        for record in matching:
            original_derivation = deepcopy(record.get("derivation"))
            record["normalized"] = _normalized(
                "os_distribution_name" if predicate == "target.os.name" else "os_distribution_version",
                value,
                record.get("value"),
                record.get("provenance", ()),
                {
                    "kind": "DERIVED",
                    "rule": "image_identity_os_metadata",
                    "source_identity_id": target_subject_id,
                    "source_field": "os.Family" if predicate == "target.os.name" else "os.Name",
                    "prior_derivation": original_derivation,
                },
            )
            record["derivation"] = deepcopy(record["normalized"]["derivation"])


def _assign_image_roles(records: list[dict[str, Any]], bundle: Mapping[str, Any], *, target_subject_id: Any) -> None:
    request = bundle.get("request")
    target = request.get("target") if isinstance(request, Mapping) else None
    target_ref = target.get("reference") if isinstance(target, Mapping) else None
    for record in records:
        if record.get("predicate") != "target.image.reference":
            continue
        value = record.get("value")
        if isinstance(value, Mapping) and "value" in value:
            value = value.get("value")
        proposal = record.get("subject_proposal") if isinstance(record.get("subject_proposal"), Mapping) else {}
        attributes = proposal.get("attributes") if isinstance(proposal.get("attributes"), Mapping) else {}
        if record.get("subject_ref") == target_subject_id or value == target_ref:
            record["image_role"] = "target_image"
        elif attributes.get("resource_type") == "image" or attributes.get("reference") != target_ref:
            record["image_role"] = "base_image"
        else:
            record["image_role"] = "ambiguous_image"


def _image_subjects(records: Iterable[Mapping[str, Any]], subjects: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    roles: dict[str, dict[str, Any]] = {}
    for record in records:
        role = record.get("image_role")
        if not role:
            continue
        ref = str(record.get("subject_ref"))
        item = roles.setdefault(ref, {"subject_ref": ref, "roles": []})
        if role not in item["roles"]:
            item["roles"].append(role)
        item.setdefault("references", []).append(deepcopy(record.get("value")))
    by_id = {str(item.get("subject_id")): item for item in subjects if isinstance(item, Mapping)}
    for ref, item in roles.items():
        identity = by_id.get(ref)
        if identity:
            item["identity"] = deepcopy(identity)
    return sorted(roles.values(), key=lambda item: str(item.get("subject_ref")))


def _identity_projection(
    records: Iterable[Mapping[str, Any]],
    subjects: Mapping[Any, Mapping[str, Any]],
    candidates: Iterable[Mapping[str, Any]],
    resources: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    candidates_by_id = {str(item.get("candidate_id")): item for item in candidates if item.get("candidate_id") is not None}
    resources_by_id = {str(item.get("resource_id")): item for item in resources if item.get("resource_id") is not None}
    grouped: dict[str, dict[str, Any]] = {}
    for record in records:
        ref = str(record.get("subject_ref"))
        role = str(record.get("identity_role", "installed"))
        item = grouped.setdefault(ref, {"subject_ref": ref, "identity_role": role, "fields": {}, "evidence_refs": [], "provenance_refs": []})
        identity = record.get("subject_identity") or subjects.get(record.get("subject_ref")) or candidates_by_id.get(ref) or resources_by_id.get(ref)
        if isinstance(identity, Mapping):
            item["identity"] = deepcopy(dict(identity))
        item["fields"].setdefault(str(record.get("predicate")), []).append({
            "value": deepcopy(record.get("value")),
            "original": deepcopy(record.get("original")),
            "normalized": _compact_normalized(record.get("normalized")),
            "state": record.get("fact_state"),
            "verification": deepcopy(record.get("verification")),
            "evidence_refs": list(record.get("evidence_reference_ids", ())),
        })
        item["evidence_refs"] = sorted(set(item["evidence_refs"]) | set(record.get("evidence_reference_ids", ())))
        item["provenance_refs"] = sorted(set(item["provenance_refs"]) | {str(ref.get("evidence_reference_id")) for ref in record.get("evidence_references", ()) if isinstance(ref, Mapping) and ref.get("evidence_reference_id")})
        if record.get("image_role"):
            item.setdefault("image_roles", []).append(record["image_role"])
    result = []
    for item in grouped.values():
        if item.get("image_roles"):
            item["image_roles"] = sorted(set(item["image_roles"]))
        result.append(item)
    return sorted(result, key=lambda item: (str(item.get("identity_role")), str(item.get("subject_ref"))))


def _compact_normalized(value: Any) -> Any:
    if not isinstance(value, Mapping):
        return deepcopy(value)
    keep = {key: deepcopy(value[key]) for key in ("value_type", "value", "ecosystem", "namespace", "name", "version", "status") if key in value}
    derivation = value.get("derivation")
    if isinstance(derivation, Mapping):
        keep["derivation"] = {
            key: deepcopy(derivation[key])
            for key in ("kind", "rule", "source_record_id", "source_predicate")
            if key in derivation
        }
    return keep


def _resolve_proposal_subject(
    proposal: Mapping[str, Any],
    subjects: Mapping[Any, Mapping[str, Any]],
    candidates: Mapping[Any, Mapping[str, Any]] | None = None,
    resources: Mapping[Any, Mapping[str, Any]] | None = None,
) -> Any:
    """Resolve only an unambiguous proposal-to-subject identity binding."""

    candidates = candidates or {}
    resources = resources or {}
    discovery_ref = proposal.get("discovery_ref")
    subject_kind = proposal.get("subject_kind", proposal.get("subject_type"))
    if not isinstance(discovery_ref, str) or not isinstance(subject_kind, str):
        return None

    if subject_kind == "candidate":
        eligible = candidates
    elif subject_kind == "resource":
        eligible = resources
    else:
        eligible = subjects
    direct_matches = []
    for subject_id, subject in eligible.items():
        if subject_kind not in {"candidate", "resource"} and not _proposal_kind_matches(subject_kind, subject.get("subject_kind")):
            continue
        if subject_id == discovery_ref or subject.get("discovery_ref") == discovery_ref:
            direct_matches.append(subject_id)
    if len(direct_matches) == 1:
        return direct_matches[0]
    if len(direct_matches) > 1:
        return None

    attributes = proposal.get("attributes")
    if not isinstance(attributes, Mapping) or not attributes:
        return None
    matches = []
    for subject_id, subject in eligible.items():
        if subject_kind not in {"candidate", "resource"} and not _proposal_kind_matches(subject_kind, subject.get("subject_kind")):
            continue
        matched = _candidate_attributes_match(attributes, subject) if subject_kind == "candidate" else _proposal_attributes_match(attributes, subject)
        if matched:
            matches.append(subject_id)
    return matches[0] if len(matches) == 1 else None


def _proposal_kind_matches(proposal_kind: Any, subject_kind: Any) -> bool:
    proposal_kind = str(proposal_kind).lower()
    subject_kind = str(subject_kind).lower()
    if proposal_kind in {"target", "image"}:
        return subject_kind in {"target", "image"}
    return proposal_kind == subject_kind


def _candidate_attributes_match(attributes: Mapping[str, Any], candidate: Mapping[str, Any]) -> bool:
    """Match a discovery proposal to a registered candidate on identity fields only."""

    key = candidate.get("candidate_key") if isinstance(candidate.get("candidate_key"), Mapping) else {}
    canonical = key.get("canonical_form") if isinstance(key, Mapping) else None
    material: dict[str, Any] = {}
    if isinstance(canonical, str):
        try:
            parsed = json.loads(canonical)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, Mapping):
            material.update(parsed)
    material.update({name: candidate.get(name) for name in ("ecosystem", "namespace", "name", "version") if candidate.get(name) is not None})
    identity_fields = ("ecosystem", "namespace", "name", "version")
    compared = [name for name in identity_fields if name in attributes and name in material]
    return len(compared) >= 3 and all(material[name] == attributes[name] for name in compared)


def _proposal_attributes_match(
    attributes: Mapping[str, Any],
    subject: Mapping[str, Any],
) -> bool:
    materials: list[Mapping[str, Any]] = []
    subject_attributes = subject.get("attributes")
    if isinstance(subject_attributes, Mapping):
        materials.append(subject_attributes)
    identity_key = subject.get("identity_key")
    if isinstance(identity_key, Mapping):
        canonical_form = identity_key.get("canonical_form")
        if isinstance(canonical_form, str):
            try:
                parsed = json.loads(canonical_form)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, Mapping):
                materials.append({key: value for key, value in parsed.items() if key != "kind"})
    candidate_key = subject.get("candidate_key")
    if isinstance(candidate_key, Mapping):
        canonical_form = candidate_key.get("canonical_form")
        if isinstance(canonical_form, str):
            try:
                parsed = json.loads(canonical_form)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, Mapping):
                materials.append(dict(parsed))
    for key in ("candidate_key", "attributes"):
        value = subject.get(key)
        if isinstance(value, Mapping):
            materials.append(dict(value))
    if any(key in subject for key in ("ecosystem", "namespace", "name", "version", "location")):
        materials.append({key: subject.get(key) for key in ("ecosystem", "namespace", "name", "version", "location") if subject.get(key) is not None})
    return any(
        all(key in material and material[key] == value for key, value in attributes.items())
        for material in materials
    )


def _identity_role(
    subject_ref: Any,
    subject_identity: Mapping[str, Any] | None,
    *,
    proposal_kind: Any,
    candidates: Mapping[Any, Mapping[str, Any]],
    resources: Mapping[Any, Mapping[str, Any]],
) -> str:
    if subject_ref in candidates or proposal_kind == "candidate":
        return "candidate"
    if subject_ref in resources or proposal_kind == "resource":
        return "resource"
    if isinstance(subject_identity, Mapping):
        if subject_identity.get("candidate_id") == subject_ref or subject_identity.get("candidate_type"):
            return "candidate"
        if subject_identity.get("resource_id") == subject_ref or subject_identity.get("resource_type"):
            return "resource"
    return "installed"


def _include_in_installed_view(record: Mapping[str, Any]) -> bool:
    return not (
        record.get("identity_role") in {"candidate", "resource"}
        and record.get("predicate") in _INSTALLED_COMPONENT_PREDICATES
    )


def _is_stale(record: Mapping[str, Any]) -> bool:
    verification = record.get("verification")
    if isinstance(verification, Mapping) and verification.get("freshness") == "FAILED":
        return True
    value = record.get("value")
    if isinstance(value, Mapping) and str(value.get("value", "")).upper() in {"STALE", "EXPIRED"}:
        return record.get("predicate") == "collection.freshness"
    return False


def _is_inapplicable(record: Mapping[str, Any]) -> bool:
    verification = record.get("verification")
    return isinstance(verification, Mapping) and verification.get("applicability") == "NOT_APPLICABLE"


def _has_failed_verification(record: Mapping[str, Any]) -> bool:
    verification = record.get("verification")
    if not isinstance(verification, Mapping):
        return False
    return any(value in {"FAILED", "INCONCLUSIVE", "NOT_CHECKED"} for value in verification.values())


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _unique_values(values: Iterable[Any]) -> list[Any]:
    result: list[Any] = []
    seen: set[str] = set()
    for value in values:
        marker = _canonical(value)
        if marker not in seen:
            seen.add(marker)
            result.append(deepcopy(value))
    return result


__all__ = [
    "APPROVED_STRATEGIES",
    "INPUT_GROUPS",
    "PatchInputAssembler",
    "assemble_patch_prompt_input",
]
