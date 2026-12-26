"""Offline benchmark adapters for preserved real Trivy reports.

This module only reads reports and local supporting artifacts.  It never starts
Docker, invokes Trivy, accesses a registry, or mutates a benchmark resource.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping
from uuid import UUID

from standalone_evidence_collector.bundle import EvidenceBundleAssembler
from standalone_evidence_collector.identity import IdentityRegistry
from standalone_evidence_collector.providers import ProviderContext, ProviderWorkPackage, ResourceLimits
from standalone_evidence_collector.providers.adapters.trivy_import import trivy_import_specification
from standalone_evidence_collector.serialization import canonical_bytes
from standalone_evidence_collector.validation import deterministic_hash_key, validate_bundle

from .composer import PromptResult, compose_patch_prompt
from .config import DEFAULT_OBJECTIVE, PromptConfig


ROOT = Path(__file__).parents[1]
FIXTURE = ROOT / "standalone_evidence_collector" / "fixtures" / "valid" / "complete_partial_bundle.json"

BENCHMARKS = {
    "B01": {"report": ROOT / "output/trivy/before/scan_2026-10-24_Tz4d6.json", "sha256": "5059f9352c1a4f3d2bf381da103e0098b01a4c4aff337011a1b8d647eaea5a3f", "component": "apache2", "cve": "CVE-2018-17199"},
    "B02": {"report": Path("/home/distorion/Downloads/resLLMtest/baseline-trivy.json"), "sha256": "10fd2f9a3751a9d447a19b0c4864d94947a4fc25c2b5a8fa0f082b2bddfc44dd", "component": "log4j-core", "cve": "CVE-2021-44228"},
    "B03": {"report": ROOT / "docs/lab/trivy_NtNJP/trivy-vulhub-struts2-2.3.30.json", "sha256": "5ca6c071f5fa52bee004ff85f9507cf15cb6f7ce491c8488d106eb5edccceda4", "component": "org.apache.struts:struts2-core", "cve": "CVE-2017-5638", "pom": ROOT / "didn't use/download/struts2-rootfs/usr/src/pom.xml", "ort": ROOT / "didn't use/download/ort-struts2-2.3.30/analyzer-result.json"},
}


def _uuid4(label: str) -> str:
    raw = bytearray(hashlib.sha256(label.encode("utf-8")).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(raw)))


def _value(observation: Mapping[str, Any]) -> Any:
    value = observation.get("value")
    return value.get("value") if isinstance(value, Mapping) else value


def _limits() -> ResourceLimits:
    # The ceiling is deliberately finite and sized from the preserved reports:
    # it is not an unbounded bypass for malformed input.
    return ResourceLimits.from_mapping({"max_snapshot_bytes": 100_000_000, "max_candidates": 2_000, "max_candidate_expansions": 2_000, "max_network_requests": 0, "max_download_bytes": 0, "max_provider_timeout_seconds": 10})


def _lineage(path: Path, base: Mapping[str, Any], *, prefix: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    source_id, acquisition_id, content_id, snapshot_id, evidence_id = (_uuid4(f"{prefix}:{part}:{digest}") for part in ("source", "acquisition", "content", "snapshot", "evidence"))
    uri = f"file://{path.resolve()}"
    source = copy.deepcopy(base["sources"][0])
    source.update(source_identity_id=source_id, source_key=deterministic_hash_key({"uri": uri}, key_type="source"), source_type="filesystem", authority="local-import", locator={"kind": "uri", "value": uri}, provider_name="trivy-import", provider_version="0.1.0")
    acquisition = copy.deepcopy(base["acquisitions"][0])
    acquisition.update(acquisition_event_id=acquisition_id, source_identity_id=source_id, status="succeeded", transport="filesystem")
    content = copy.deepcopy(base["contents"][0])
    content.update(content_identity_id=content_id, content_key=deterministic_hash_key({"sha256": digest}, key_type="content"), digest={"algorithm": "sha256", "encoding": "hex", "value": digest}, byte_length=len(data))
    snapshot = copy.deepcopy(base["snapshots"][0])
    snapshot.update(snapshot_identity_id=snapshot_id, acquisition_event_id=acquisition_id, content_identity_id=content_id, snapshot_key=deterministic_hash_key({"acquisition": acquisition_id, "content": digest}, key_type="snapshot"))
    evidence = copy.deepcopy(base["evidence_references"][0])
    evidence.update(evidence_reference_id=evidence_id, source_identity_id=source_id, acquisition_event_id=acquisition_id, snapshot_identity_id=snapshot_id, content_identity_id=content_id, locator={"kind": "uri", "value": uri})
    return [source], [acquisition], [content], [snapshot], [evidence]


def _rewrite_observation(item: Mapping[str, Any], *, attempt_id: str, subject_ref: str, target_id: str, evidence_id: str, source_id: str, acquisition_id: str, snapshot_id: str, content_id: str, path: Path) -> dict[str, Any]:
    result = copy.deepcopy(dict(item))
    result["origin_attempt_id"] = attempt_id
    result["evidence_references"] = [evidence_id]
    result["subject_ref"] = subject_ref if "component." in str(result.get("predicate", "")) or "package." in str(result.get("predicate", "")) else target_id
    result.pop("subject_proposal", None)
    result["provenance"] = {"source_identity_id": source_id, "acquisition_event_id": acquisition_id, "snapshot_identity_id": snapshot_id, "content_identity_id": content_id, "locator": {"kind": "file_path", "value": str(path)}}
    return result


def _supplemental_observation(template: Mapping[str, Any], *, predicate: str, value: Mapping[str, Any], component_id: str, attempt_id: str, evidence_id: str, source_id: str, acquisition_id: str, snapshot_id: str, content_id: str, path: Path, ordinal: int) -> dict[str, Any]:
    locator = {"kind": "file_path", "value": str(path)}
    item = copy.deepcopy(dict(template))
    item.update({"observation_id": _uuid4(f"observation:{predicate}:{path}:{ordinal}"), "observation_key": deterministic_hash_key({"predicate": predicate, "subject": component_id, "locator": locator}, key_type="observation"), "predicate": predicate, "value": dict(value), "status": "OBSERVED", "origin_attempt_id": attempt_id, "subject_ref": component_id, "provenance": {"source_identity_id": source_id, "acquisition_event_id": acquisition_id, "snapshot_identity_id": snapshot_id, "content_identity_id": content_id, "locator": locator}, "evidence_references": [evidence_id]})
    item.pop("subject_proposal", None)
    return item


def _import_case(case_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    spec = BENCHMARKS[case_id]
    path = Path(spec["report"])
    if not path.is_file():
        raise FileNotFoundError(path)
    actual_hash = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual_hash != spec["sha256"]:
        raise ValueError(f"benchmark hash mismatch for {case_id}: {actual_hash}")
    report = json.loads(path.read_text(encoding="utf-8"))
    # Apply the benchmark's explicit CVE selector in memory.  The source file
    # and its hash remain the complete preserved report; no facts are invented
    # and unrelated findings are not silently treated as target evidence.
    scoped_report = copy.deepcopy(report)
    scoped_results = []
    for result_record in scoped_report.get("Results", ()):
        if not isinstance(result_record, Mapping):
            continue
        selected = [item for item in result_record.get("Vulnerabilities", ()) if isinstance(item, Mapping) and item.get("VulnerabilityID") == spec["cve"]]
        if selected:
            result_record["Vulnerabilities"] = selected
            scoped_results.append(result_record)
    scoped_report["Results"] = scoped_results
    base = json.loads(FIXTURE.read_text(encoding="utf-8"))
    source, acquisition, content, snapshot, evidence = _lineage(path, base, prefix=case_id)
    ids = {"target": base["identities"]["subjects"][0]["subject_id"], "component": base["identities"]["subjects"][1]["subject_id"], "task": base["tasks"][0]["task_id"], "attempt": base["attempts"][0]["attempt_id"], "result": base["provider_results"][0]["provider_result_id"]}
    provenance = {"source_identity_id": source[0]["source_identity_id"], "acquisition_event_id": acquisition[0]["acquisition_event_id"], "snapshot_identity_id": snapshot[0]["snapshot_identity_id"], "content_identity_id": content[0]["content_identity_id"], "observed_at": "2026-12-06T00:00:01Z", "evidence_reference_ids": [evidence[0]["evidence_reference_id"]]}
    provider = trivy_import_specification()
    limits = _limits()
    work = ProviderWorkPackage(request_id=base["request"]["request_id"], task_id=ids["task"], attempt_id=ids["attempt"], provider_id="trivy-import", inputs={"document": scoped_report, "provenance": provenance, "source_locators": {"default": {"kind": "file_path", "value": str(path)}}}, requested_predicates=provider.supported_predicates, allowed_operations=provider.allowed_operations, limits=limits, timeout_seconds=10)
    result = provider.provider.collect(ProviderContext(IdentityRegistry(), object(), allowed_operations=provider.allowed_operations, limits=limits), work)
    if result.status != "COLLECTED":
        raise ValueError(f"Trivy import failed for {case_id}: {result.errors}")
    observations = []
    component_subjects: dict[str, str] = {}
    extra_component_subjects: list[dict[str, Any]] = []
    primary_component_identity_key: dict[str, Any] | None = None
    primary_component_assigned = False

    def component_ref(proposal: Mapping[str, Any]) -> str:
        nonlocal primary_component_assigned, primary_component_identity_key
        attrs = proposal.get("attributes", {}) if isinstance(proposal, Mapping) else {}
        if not isinstance(attrs, Mapping):
            return ids["component"]
        identity = {
            key: attrs[key]
            for key in ("purl", "name", "version")
            if attrs.get(key) not in (None, "")
        }
        if not identity:
            return ids["component"]
        identity_key = deterministic_hash_key({"kind": "component", **identity}, key_type="component")
        lookup = identity_key["digest"]["value"]
        if lookup in component_subjects:
            return component_subjects[lookup]
        name = str(attrs.get("name") or identity.get("purl") or "component")
        if name == spec["component"] and not primary_component_assigned:
            subject_id = ids["component"]
            primary_component_identity_key = identity_key
            primary_component_assigned = True
        else:
            subject_id = _uuid4(f"{case_id}:component:{lookup}")
        component_subjects[lookup] = subject_id
        if subject_id != ids["component"]:
            subject = copy.deepcopy(base["identities"]["subjects"][1])
            subject.update(subject_id=subject_id, display_name=name, identity_key=identity_key, attributes=dict(attrs))
            extra_component_subjects.append(subject)
        return subject_id

    for item in result.output.to_record()["observations"]:
        value = _value(item)
        proposal = item.get("subject_proposal") or {}
        attrs = proposal.get("attributes", {}) if isinstance(proposal, Mapping) else {}
        canonical_component_name = str(attrs.get("name", ""))
        component_match = (
            spec["component"] in canonical_component_name
            or spec["component"].rsplit(":", 1)[-1] == canonical_component_name
        )
        if value == spec["cve"] or component_match or str(item.get("predicate", "")).startswith("target."):
            subject_ref = component_ref(proposal) if "component." in str(item.get("predicate", "")) or "package." in str(item.get("predicate", "")) else ids["target"]
            observations.append(_rewrite_observation(item, attempt_id=ids["attempt"], subject_ref=subject_ref, target_id=ids["target"], evidence_id=evidence[0]["evidence_reference_id"], source_id=source[0]["source_identity_id"], acquisition_id=acquisition[0]["acquisition_event_id"], snapshot_id=snapshot[0]["snapshot_identity_id"], content_id=content[0]["content_identity_id"], path=path))
    extra_sources: list[dict[str, Any]] = []
    extra_acquisitions: list[dict[str, Any]] = []
    extra_contents: list[dict[str, Any]] = []
    extra_snapshots: list[dict[str, Any]] = []
    extra_evidence: list[dict[str, Any]] = []
    if case_id == "B03":
        # These are imported local files retained with the benchmark.  Their
        # contents are read as evidence; no Maven process or network call runs.
        for extra_path in (Path(spec["pom"]), Path(spec["ort"])):
            lineage = _lineage(extra_path, base, prefix=f"{case_id}:{extra_path}")
            extra_sources.extend(lineage[0]); extra_acquisitions.extend(lineage[1]); extra_contents.extend(lineage[2]); extra_snapshots.extend(lineage[3]); extra_evidence.extend(lineage[4])
        pom_ref = extra_evidence[0]["evidence_reference_id"]
        ort_ref = extra_evidence[1]["evidence_reference_id"]
        with Path(spec["ort"]).open(encoding="utf-8") as handle:
            ort = json.load(handle)
        packages = [item.get("purl") for item in ort.get("analyzer", {}).get("result", {}).get("packages", ()) if item.get("purl")]
        observations.append(_supplemental_observation(observations[0], predicate="source.path", value={"value_type": "string", "value": str(Path(spec["pom"]))}, component_id=ids["component"], attempt_id=ids["attempt"], evidence_id=pom_ref, source_id=extra_sources[0]["source_identity_id"], acquisition_id=extra_acquisitions[0]["acquisition_event_id"], snapshot_id=extra_snapshots[0]["snapshot_identity_id"], content_id=extra_contents[0]["content_identity_id"], path=Path(spec["pom"]), ordinal=1))
        observations.append(_supplemental_observation(observations[0], predicate="dependency.graph", value={"value_type": "object", "value": {"declared": "org.apache.struts:struts2-core:2.3.30", "resolved_purls": packages}}, component_id=ids["component"], attempt_id=ids["attempt"], evidence_id=ort_ref, source_id=extra_sources[1]["source_identity_id"], acquisition_id=extra_acquisitions[1]["acquisition_event_id"], snapshot_id=extra_snapshots[1]["snapshot_identity_id"], content_id=extra_contents[1]["content_identity_id"], path=Path(spec["ort"]), ordinal=2))
    data = copy.deepcopy(base)
    data["request"]["target_reference"] = {"requested_reference": report.get("ArtifactName", case_id), "expected_image_identity": report.get("ArtifactID", "UNKNOWN")}
    data["request"]["scanner"]["result_ref"] = f"file://{path.resolve()}"
    data["tasks"][0]["state"] = "COLLECTED"
    data["attempts"][0].update(state="COLLECTED", fact_publication="ACCEPTED", published=True)
    data["provider_results"][0].update(status="COLLECTED", output={"output_type": "observation_batch", "observations": observations}, raw_snapshot_ids=[snapshot[0]["snapshot_identity_id"]])
    data["sources"], data["acquisitions"], data["contents"], data["snapshots"], data["evidence_references"] = source + extra_sources, acquisition + extra_acquisitions, content + extra_contents, snapshot + extra_snapshots, evidence + extra_evidence
    data["identities"]["subjects"][0]["display_name"] = report.get("ArtifactName", case_id)
    data["identities"]["subjects"][0]["attributes"] = {"reference": report.get("ArtifactName", case_id), "digest": report.get("ArtifactID")}
    data["identities"]["subjects"][1]["display_name"] = spec["component"]
    data["identities"]["subjects"][1]["attributes"] = {"name": spec["component"]}
    if primary_component_identity_key is not None:
        data["identities"]["subjects"][1]["identity_key"] = primary_component_identity_key
    data["identities"]["subjects"].extend(extra_component_subjects)
    data["identities"]["candidates"] = []
    data["identities"]["resources"] = []
    bundle = EvidenceBundleAssembler().assemble(data["request"], data["provider_results"], data["identities"], data["tasks"], data["attempts"], sources=data["sources"], acquisitions=data["acquisitions"], contents=data["contents"], snapshots=data["snapshots"], evidence_references=data["evidence_references"], observations=(), errors=(), warnings=(), created_at="2026-12-06T00:00:00Z", bundle_id=data["bundle_id"])
    validation = validate_bundle(bundle)
    if not validation.valid:
        raise ValueError(f"assembled benchmark bundle invalid for {case_id}: {validation.issues}")
    return bundle, {"case": case_id, "report": str(path), "report_sha256": actual_hash, "observations": len(observations), "component": spec["component"], "cve": spec["cve"], "collection_status": bundle["collection_status"]}


def evaluate_benchmark(
    case_id: str,
    strategy: str,
    controls: Mapping[str, Any] | None = None,
    *,
    objective: str = DEFAULT_OBJECTIVE,
) -> tuple[PromptResult, dict[str, Any]]:
    bundle, metadata = _import_case(case_id)
    result = compose_patch_prompt(bundle, PromptConfig(strategy=strategy, objective=objective), controls)
    projection = result.formatted.get("context_projection", {})
    facts = projection.get("facts", ()) if isinstance(projection, Mapping) else ()
    evidence = projection.get("evidence", ()) if isinstance(projection, Mapping) else ()
    metadata.update({
        "strategy": strategy,
        "objective": objective,
        "mode": result.mode,
        "readiness": result.readiness,
        "prompt_chars": len(result.prompt),
        "projected_fact_count": len(facts),
        "projected_evidence_count": len(evidence),
        "omitted_count": len(result.formatted.get("omitted", ())),
        "evidence_reference_coverage": sum(1 for item in evidence if item.get("ref")) if isinstance(evidence, list) else 0,
    })
    return result, metadata


__all__ = ["BENCHMARKS", "evaluate_benchmark"]
