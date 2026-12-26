"""Unified offline pipeline and output management.

The collector boundary is deliberately narrow. WP03 imports the generic
collector service expected from WP01; it does not implement a second
collector or call providers directly. The expected boundary is:

    standalone_evidence_collector.service:collect_evidence(**kwargs) -> CollectionResult
    (a future ``collect(request)`` mapping API is accepted as well)

The returned value must contain a validated v1 EvidenceBundle. If WP01 is
unavailable, ``collect`` and ``run`` fail with an actionable error.
Generation and validation remain usable with existing bundle files.
"""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import importlib
import json
from pathlib import Path
import subprocess
from typing import Any, Mapping
from uuid import uuid4
from urllib.parse import urlparse

from standalone_evidence_collector.serialization import with_bundle_digest
from standalone_evidence_collector.validation import validate_bundle
from .assembler.authority import (
    DebianPackageCompatibilityAuthority,
    DebianSecurityTrackerAuthority,
    PackageAvailabilityAuthority,
    TrivyFindingAuthority,
)

from .composer import ComposerError, PromptResult, compose_patch_prompt
from .config import PromptConfig, validate_config


COLLECTOR_SERVICE_IMPORT = "standalone_evidence_collector.service:collect_evidence"


class PipelineError(ValueError):
    """Actionable error at the unified CLI boundary."""


class CollectorUnavailableError(PipelineError):
    """WP01 generic collector service is not available."""


def read_json(path: str | Path, *, label: str) -> Any:
    """Read one JSON document with a user-facing error."""

    location = Path(path)
    try:
        return json.loads(location.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise PipelineError(f"{label} file does not exist: {location}") from exc
    except OSError as exc:
        raise PipelineError(f"unable to read {label} file {location}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise PipelineError(f"{label} file is not valid JSON ({location}): {exc.msg}") from exc


def read_json_object_or_literal(value: str, *, label: str) -> Any:
    """Read a JSON path when it exists, otherwise parse an inline JSON value."""

    candidate = Path(value)
    if candidate.exists():
        return read_json(candidate, label=label)
    try:
        return json.loads(value)
    except json.JSONDecodeError as exc:
        raise PipelineError(
            f"{label} must be an existing JSON file or an inline JSON value: {exc.msg}"
        ) from exc


def validate_evidence_bundle(bundle: Mapping[str, Any]) -> dict[str, Any]:
    """Reject invalid collector bundles before any prompt generation."""

    if not isinstance(bundle, Mapping):
        raise PipelineError("EvidenceBundle must be a JSON object")
    validation = validate_bundle(bundle)
    if not validation.valid:
        details = [
            {"path": issue.path, "code": issue.code, "message": issue.message}
            for issue in validation.issues
        ]
        preview = "; ".join(f"{item['path']}: {item['code']}" for item in details[:5])
        raise PipelineError(
            f"invalid EvidenceBundle; fix collector validation errors before generation: {preview}"
        )
    return {
        "valid": True,
        "bundle_id": bundle.get("bundle_id"),
        "contract_version": bundle.get("contract_version"),
        "collection_status": bundle.get("collection_status"),
        "issue_count": 0,
        "issues": [],
    }


def compose_validated_bundle(
    bundle: Mapping[str, Any],
    config: PromptConfig | Mapping[str, Any],
    controls: Mapping[str, Any] | None = None,
    *,
    modules: Mapping[str, Any] | str | Path | None = None,
    research_profile_module: Mapping[str, Any] | None = None,
    profile_id: str | None = None,
    research_strategy_id: str | None = None,
) -> PromptResult:
    """Validate first, then invoke the existing composer."""

    validate_evidence_bundle(bundle)
    try:
        return compose_patch_prompt(
            bundle, validate_config(config), controls, modules=modules,
            research_profile_module=research_profile_module,
            profile_id=profile_id, research_strategy_id=research_strategy_id,
        )
    except ComposerError as exc:
        raise PipelineError(f"prompt generation failed: {exc}") from exc


def evidence_coverage(result: PromptResult, bundle: Mapping[str, Any]) -> dict[str, Any]:
    """Export a deterministic, evidence-only coverage view."""

    groups: dict[str, Any] = {}
    for key, group in result.patch_prompt_input.get("collected_facts", {}).items():
        if not isinstance(group, Mapping):
            continue
        groups[key] = {
            "status": group.get("status"),
            "fact_count": len(group.get("facts", ())) if isinstance(group.get("facts"), list) else 0,
            "missing": deepcopy(group.get("missing", ())),
            "missing_information": deepcopy(group.get("missing_information", ())),
            "conflicts": deepcopy(group.get("conflicts", ())),
            "verification": deepcopy(group.get("verification", {})),
        }
    return {
        "schema": "kalama.evidence-coverage/v1",
        "bundle_id": bundle.get("bundle_id"),
        "collection_status": bundle.get("collection_status"),
        "groups": groups,
        "effective_controls": result.effective_controls,
    }


def readiness(result: PromptResult, bundle: Mapping[str, Any]) -> dict[str, Any]:
    """Export the selected strategy readiness and final mode."""

    return {
        "schema": "kalama.prompt-readiness/v1",
        "bundle_id": bundle.get("bundle_id"),
        "strategy": result.strategy,
        "objective": getattr(result, "objective", None),
        "mode": result.mode,
        "ready": bool(result.readiness.get("ready")),
        "status": result.readiness.get("status", result.mode),
        "readiness": deepcopy(result.readiness),
        "effective_controls": result.effective_controls,
    }


def build_host_authority(bundle: Mapping[str, Any]):
    """Build the existing host verifiers for a collected Bundle.

    URLs are restricted to the authorities already used by the pilot.  The
    verifiers still re-read and hash content; Bundle ``trust`` or relation
    status is never accepted as proof.
    """
    checks = []
    sources = bundle.get("sources", ()) if isinstance(bundle, Mapping) else ()
    references = bundle.get("evidence_references", ()) if isinstance(bundle, Mapping) else ()
    contents = bundle.get("contents", ()) if isinstance(bundle, Mapping) else ()
    for source in sources:
        if not isinstance(source, Mapping):
            continue
        locator = source.get("locator", {})
        value = locator.get("value") if isinstance(locator, Mapping) else None
        authority = source.get("authority")
        if authority == "trivy-import" and locator.get("kind") == "file_path" and isinstance(value, str):
            ref = next((item for item in references if item.get("source_identity_id") == source.get("source_identity_id")), None)
            content = next((item for item in contents if isinstance(ref, Mapping) and item.get("content_identity_id") == ref.get("content_identity_id")), None)
            digest = content.get("digest", {}).get("value") if isinstance(content, Mapping) else None
            if isinstance(digest, str):
                checks.append(TrivyFindingAuthority(value, digest))
        if not isinstance(value, str) or locator.get("kind") != "uri":
            continue
        host = (urlparse(value).hostname or "").lower()
        if authority == "package-acquisition" and host in {"snapshot.debian.org", "archive.debian.org"}:
            checks.append(PackageAvailabilityAuthority(allowed_hosts=(host,), allowed_urls=(value,)))
            checks.append(DebianPackageCompatibilityAuthority(allowed_hosts=(host,), allowed_urls=(value,)))
        elif authority == "debian-security-tracker" and host == "security-tracker.debian.org":
            checks.append(DebianSecurityTrackerAuthority(allowed_hosts=(host,), allowed_urls=(value,)))

    def verify(kind: str, record: Mapping[str, Any], current: Mapping[str, Any]) -> bool:
        failures = []
        for check in checks:
            if check(kind, record, current) is True:
                verify.last_reason = "VERIFIED"
                return True
            reason = getattr(check, "failure_reason", "UNSUPPORTED")
            if reason != "UNSUPPORTED":
                failures.append(reason)
        verify.last_reason = next((reason for reason in ("DIGEST_MISMATCH", "NETWORK_ERROR", "SOURCE_READ_ERROR", "CONTENT_LIMIT", "NOT_FOUND")
                                   if reason in failures), "UNTRUSTED_SOURCE")
        return False

    verify.last_reason = "UNTRUSTED_SOURCE"

    return verify


def _json_text(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n"


def _canonical_hash(value: Any) -> str:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _source_revision() -> str:
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=Path(__file__).resolve().parents[1],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.SubprocessError):
        return "UNKNOWN"
    revision = completed.stdout.strip()
    if not revision:
        return "UNKNOWN"
    try:
        dirty = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=all"],
            cwd=Path(__file__).resolve().parents[1],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return f"{revision}+STATUS_UNKNOWN"
    return f"{revision}+DIRTY" if dirty else revision


def reproducibility_metadata(
    bundle: Mapping[str, Any],
    result: PromptResult,
    *,
    invocation_parameters: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build replay metadata without adding fields to frozen contracts."""

    invocation = {
        "strategy": result.strategy,
        "objective": result.objective,
        "format": result.formatted["prompt_configuration"].get("format"),
        "effective_controls": result.effective_controls,
    }
    if invocation_parameters is not None:
        invocation.update(deepcopy(dict(invocation_parameters)))
    return {
        "source_revision": _source_revision(),
        "invocation_parameters": invocation,
        "input_hashes": {
            "evidence_bundle_sha256": _canonical_hash(bundle),
            "patch_prompt_input_sha256": _canonical_hash(result.patch_prompt_input),
            "prompt_sha256": hashlib.sha256(result.prompt.encode("utf-8")).hexdigest(),
        },
        "provider_execution_results": deepcopy(bundle.get("provider_results", [])),
    }


def write_generation_outputs(
    output_dir: str | Path,
    bundle: Mapping[str, Any],
    result: PromptResult,
) -> dict[str, str]:
    """Write the five stable WP04 output files and return their paths."""

    directory = Path(output_dir)
    try:
        directory.mkdir(parents=True, exist_ok=True)
        metadata = reproducibility_metadata(bundle, result)
        coverage = evidence_coverage(result, bundle)
        coverage["reproducibility"] = metadata
        readiness_report = readiness(result, bundle)
        readiness_report["reproducibility"] = metadata
        files = {
            "evidence_bundle.json": _json_text(bundle),
            "patch_prompt_input.json": _json_text(result.patch_prompt_input),
            "evidence_coverage.json": _json_text(coverage),
            "readiness.json": _json_text(readiness_report),
            "final_prompt.txt": f"MODE: {result.mode}\n\n{result.prompt}",
        }
        if result.module_manifest:
            files["module_manifest.json"] = _json_text(result.module_manifest)
            files["contract_configuration.json"] = _json_text(result.formatted["contract_config"])
            files["generation_config.json"] = _json_text(result.module_manifest["generation_config"])
        response_schema = result.patch_prompt_input.get("prompt_configuration", {}).get("output_requirements", {}).get("response_schema")
        if response_schema is not None:
            files["response_schema.json"] = _json_text(response_schema)
        paths: dict[str, str] = {}
        for name, content in files.items():
            path = directory / name
            path.write_text(content, encoding="utf-8")
            paths[name] = str(path)
        return paths
    except OSError as exc:
        raise PipelineError(f"unable to write output directory {directory}: {exc}") from exc


def write_collection_output(output_dir: str | Path, bundle: Mapping[str, Any]) -> dict[str, str]:
    """Write the collection-only EvidenceBundle output."""

    validate_evidence_bundle(bundle)
    directory = Path(output_dir)
    try:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / "evidence_bundle.json"
        path.write_text(_json_text(bundle), encoding="utf-8")
        return {path.name: str(path)}
    except OSError as exc:
        raise PipelineError(f"unable to write output directory {directory}: {exc}") from exc


def build_collection_request(
    *,
    image: Any,
    trivy_report: Any,
    findings: list[str] | None = None,
    supporting_evidence: Mapping[str, Any] | list[Any] | None = None,
    policy: Mapping[str, Any] | None = None,
    limits: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the WP01 request without interpreting provider-specific data."""

    if not isinstance(trivy_report, Mapping):
        raise PipelineError("Trivy report must be a JSON object")
    if policy is not None and not isinstance(policy, Mapping):
        raise PipelineError("collection policy must be a JSON object")
    if limits is not None and not isinstance(limits, Mapping):
        raise PipelineError("resource limits must be a JSON object")
    return {
        "target_image": deepcopy(image),
        "trivy_report": deepcopy(dict(trivy_report)),
        "finding_selection": list(findings or ()),
        "supporting_evidence": deepcopy(
            dict(supporting_evidence) if isinstance(supporting_evidence, Mapping)
            else list(supporting_evidence or ())
        ),
        "collection_policy": deepcopy(dict(policy or {})),
        "resource_limits": deepcopy(dict(limits or {})),
    }


def collect_with_generic_service(request: Mapping[str, Any]) -> Mapping[str, Any]:
    """Call WP01's generic service through the documented import boundary."""

    try:
        module = importlib.import_module("standalone_evidence_collector.service")
    except ModuleNotFoundError as exc:
        if exc.name != "standalone_evidence_collector.service":
            raise CollectorUnavailableError(
                f"generic collector service failed to import: {exc}"
            ) from exc
        raise CollectorUnavailableError(
            f"generic collector API is unavailable ({COLLECTOR_SERVICE_IMPORT}); "
            "implement WP01 before using collect or run"
        ) from exc
    collect = getattr(module, "collect", None)
    collect_evidence = getattr(module, "collect_evidence", None)
    if not callable(collect) and not callable(collect_evidence):
        raise CollectorUnavailableError(
            f"generic collector module does not expose {COLLECTOR_SERVICE_IMPORT} or collect(request)"
        )
    target = request.get("target_image")
    if isinstance(target, str):
        target = {"reference": target}
    if not isinstance(target, Mapping) or not target:
        raise PipelineError("target image identity must be a non-empty JSON object or image reference")
    try:
        if callable(collect):
            collected = collect(request)
        else:
            raw_supporting = request.get("supporting_evidence") or {}
            if isinstance(raw_supporting, Mapping):
                supporting = deepcopy(dict(raw_supporting))
            elif isinstance(raw_supporting, list):
                supporting = {}
                for item in raw_supporting:
                    if not isinstance(item, Mapping):
                        raise PipelineError("supporting evidence must contain JSON objects")
                    for key, records in item.items():
                        if isinstance(records, list):
                            supporting.setdefault(str(key), []).extend(deepcopy(records))
            else:
                raise PipelineError("supporting evidence must be a JSON object or list of objects")
            collected = collect_evidence(
                target_image_identity=target,
                trivy_report=request.get("trivy_report"),
                finding_selection=request.get("finding_selection") or None,
                supporting_evidence=supporting or None,
                collection_policy=request.get("collection_policy") or None,
                resource_limits=request.get("resource_limits") or None,
            )
    except Exception as exc:
        raise PipelineError(f"generic collector service failed: {exc}") from exc
    bundle = getattr(collected, "bundle", collected)
    if not isinstance(bundle, Mapping):
        raise PipelineError("generic collector must return an EvidenceBundle JSON object")
    validate_evidence_bundle(bundle)
    report_path = request.get("trivy_report_path")
    if isinstance(report_path, str) and report_path:
        bundle = produce_relations_after_collection(bundle, report_path=report_path, policy=request.get("collection_policy"))
    return bundle


def produce_relations_after_collection(
    bundle: Mapping[str, Any],
    *,
    report_path: str | Path,
    policy: Mapping[str, Any] | None = None,
) -> Mapping[str, Any]:
    """Run host-authorized relation production after collection.

    ``finding.affects`` is always attempted from the exact Trivy file.  The
    optional correction/compatibility steps require explicit allowlisted
    sources; no relation is inferred from FixedVersion or availability alone.
    """
    from .assembler.relation_producer import (
        produce_debian_candidate_compatibility,
        produce_debian_candidate_correction,
        produce_trivy_finding_relations,
    )

    result: Mapping[str, Any] = bundle

    def relation_gap(current: Mapping[str, Any], predicate: str, error: Exception) -> Mapping[str, Any]:
        updated = deepcopy(dict(current))
        warnings = list(updated.get("warnings", ()))
        warnings.append({
            "warning_id": str(uuid4()),
            "code": "UNKNOWN_VALUE",
            "message": f"relation production {predicate} unavailable: {error}",
            "occurred_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        })
        updated["warnings"] = warnings
        return with_bundle_digest(updated)

    try:
        result = produce_trivy_finding_relations(result, report_path)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        result = relation_gap(result, "finding.affects", exc)
        return result

    config = policy.get("relation_production", {}) if isinstance(policy, Mapping) else {}
    if not isinstance(config, Mapping) or config.get("enabled") is not True:
        return result
    relations = result.get("fact_registry", {}).get("relations", ())
    finding_relations = [item for item in relations if item.get("predicate") == "finding.affects"]
    if not finding_relations:
        return result
    availability = [
        item for item in result.get("observations", ())
        if item.get("predicate") == "package.available_version" and item.get("status") == "OBSERVED"
    ]
    for finding_relation in finding_relations:
        finding_id = finding_relation.get("subject", {}).get("identity_id")
        component_id = finding_relation.get("object", {}).get("identity_id")
        for observation in availability:
            candidate_id = observation.get("subject_ref")
            if not isinstance(candidate_id, str):
                continue
            candidate = next((item for item in result.get("identities", {}).get("candidates", ()) if item.get("candidate_id") == candidate_id), None)
            if not isinstance(candidate, Mapping) or observation.get("value", {}).get("value") != candidate.get("version"):
                continue
            locator = observation.get("provenance", {}).get("locator", {})
            metadata_url = locator.get("value") if locator.get("kind") == "uri" else None
            if isinstance(metadata_url, str):
                try:
                    result = produce_debian_candidate_compatibility(
                        result,
                        candidate_id=candidate_id,
                        component_id=component_id,
                        metadata_source_url=metadata_url,
                        origin_attempt_id=observation.get("origin_attempt_id"),
                    )
                except (OSError, ValueError, TypeError, KeyError) as exc:
                    result = relation_gap(result, "candidate.compatible", exc)
            break
        advisory_urls = config.get("advisory_urls", ())
        if isinstance(advisory_urls, str):
            advisory_urls = (advisory_urls,)
        for advisory_url in advisory_urls or ():
            candidate_id = next((item.get("subject_ref") for item in availability if isinstance(item.get("subject_ref"), str)), None)
            if not candidate_id:
                continue
            try:
                result = produce_debian_candidate_correction(
                    result,
                    advisory_url,
                    candidate_id=candidate_id,
                    finding_id=finding_id,
                    allowed_host=str(config.get("advisory_host", "security-tracker.debian.org")),
                    origin_attempt_id=finding_relation.get("origin_attempt_id"),
                )
            except (OSError, ValueError, TypeError, KeyError) as exc:
                result = relation_gap(result, "candidate.corrects", exc)
            break
    validate_evidence_bundle(result)
    return result


__all__ = [
    "COLLECTOR_SERVICE_IMPORT",
    "CollectorUnavailableError",
    "PipelineError",
    "build_collection_request",
    "collect_with_generic_service",
    "build_host_authority",
    "produce_relations_after_collection",
    "compose_validated_bundle",
    "evidence_coverage",
    "read_json",
    "read_json_object_or_literal",
    "readiness",
    "reproducibility_metadata",
    "validate_evidence_bundle",
    "write_collection_output",
    "write_generation_outputs",
]
