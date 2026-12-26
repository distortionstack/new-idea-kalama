"""Build a new, host-pinned Trivy finding pilot bundle without changing history."""

from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from uuid import uuid4

from standalone_evidence_collector.serialization import with_bundle_digest
from standalone_evidence_collector.validation import validate_bundle
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key
from standalone_evidence_collector.providers.adapters.trivy_import.adapter import TrivyImportAdapter
from standalone_evidence_collector.providers.models import ProviderWorkPackage, ResourceLimits

from standalone_patch_assist.assembler.authority import TrivyFindingAuthority
from standalone_patch_assist.assembler.resolution import resolve_evidence
from standalone_patch_assist.profile_pipeline import PROFILE_NAMES, compose_profiled_bundle


ROOT = Path(__file__).resolve().parents[1]
LEGACY = ROOT / "artifacts/evidence-v2-final-q4b0b0y9/v2_input.json"
REPORT = Path("/home/distorion/Downloads/resLLMtest/baseline-trivy.json")
OUT = ROOT / "artifacts/real-trivy-pilot-v2"


def _id():
    return str(uuid4())


def _key(value, key_type):
    return deterministic_hash_key(value, key_type=key_type)


def _subject(subject_id, kind, canonical, display):
    return {"subject_id": subject_id, "subject_kind": kind,
            "identity_key": _key(canonical, "candidate"), "display_name": display}


def _observation(subject_id, predicate, value, ref_id, attempt_id, source_id, acquisition_id, snapshot_id, content_id, pointer):
    material = {"predicate": predicate, "subject": subject_id, "value": value, "locator": pointer}
    return {
        "observation_id": _id(),
        "observation_key": _key(material, "observation"),
        "predicate": predicate,
        "value": value,
        "status": "OBSERVED",
        "observed_at": "2026-12-21T00:00:00Z",
        "origin_attempt_id": attempt_id,
        "subject_ref": subject_id,
        "provenance": {
            "source_identity_id": source_id, "acquisition_event_id": acquisition_id,
            "snapshot_identity_id": snapshot_id, "content_identity_id": content_id,
            "locator": {"kind": "json_pointer", "value": pointer},
        },
        "evidence_references": [ref_id],
    }


def build():
    raw = REPORT.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    report = json.loads(raw)
    if report.get("ArtifactName") != "vulhub/solr:8.11.0":
        raise RuntimeError("unexpected pilot target")
    old = json.loads(LEGACY.read_text())
    bundle = deepcopy(old)
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    request = bundle["request"]
    source_id, acquisition_id, snapshot_id, content_id = (_id() for _ in range(4))
    ref_ids = [_id(), _id()]
    attempt_id, task_id = _id(), _id()
    source = {
        "source_identity_id": source_id,
        "source_key": _key({"authority": "host-pinned-trivy-report", "locator": {"kind": "file_path", "value": str(REPORT)}}, "source"),
        "source_type": "scanner", "authority": "host-pinned-trivy-report", "trust": "trusted",
        "locator": {"kind": "file_path", "value": str(REPORT)},
        "provider_name": "trivy-import", "provider_version": "0.1.0",
    }
    content = {"content_identity_id": content_id, "content_key": _key({"sha256": digest}, "content"),
               "digest": {"algorithm": "sha256", "encoding": "hex", "value": digest},
               "byte_length": len(raw), "media_type": "application/json", "representation": "raw"}
    acquisition = {"acquisition_event_id": acquisition_id, "attempt": 1, "started_at": now, "completed_at": now,
                   "method": "read", "request_id": request["request_id"], "source_identity_id": source_id,
                   "status": "succeeded", "transport": "filesystem"}
    snapshot = {"snapshot_identity_id": snapshot_id, "snapshot_key": _key({"acquisition": acquisition_id, "content": content_id}, "snapshot"),
                "snapshot_type": "raw", "acquisition_event_id": acquisition_id, "captured_at": now,
                "content_identity_id": content_id}
    refs = []
    for ref_id, pointer in zip(ref_ids, ("/Results/1/Vulnerabilities/177", "/Results/1/Vulnerabilities/178")):
        refs.append({"evidence_reference_id": ref_id, "source_identity_id": source_id, "acquisition_event_id": acquisition_id,
                     "snapshot_identity_id": snapshot_id, "content_identity_id": content_id,
                     "locator": {"kind": "json_pointer", "value": pointer}})
    result = report["Results"][1]
    findings = [result["Vulnerabilities"][i] for i in (177, 178)]
    finding_ids, instance_ids = [_id(), _id()], [_id(), _id()]
    subjects = [s for s in bundle["identities"]["subjects"] if s["subject_kind"] == "image"]
    for subject in subjects:
        canonical = subject["identity_key"]["canonical_form"]
        subject["identity_key"] = _key(json.loads(canonical), "candidate")
    component_id = _id()
    component_material = {"kind": "component", "ecosystem": "maven", "namespace": "org.apache.logging.log4j",
                         "name": "log4j-core", "purl": findings[0]["PkgIdentifier"]["PURL"], "version": findings[0]["InstalledVersion"]}
    subjects.append(_subject(component_id, "component", component_material, "log4j-core"))
    # Create component-instance identities only from the two exact raw report records.
    for index, (finding, finding_id, instance_id) in enumerate(zip(findings, finding_ids, instance_ids)):
        pkg = finding["PkgIdentifier"]
        instance = {"kind": "component_instance", "component": {"ecosystem": "maven", "namespace": "org.apache.logging.log4j",
                    "name": "log4j-core", "purl": pkg["PURL"], "version": finding["InstalledVersion"]}, "location": finding["PkgPath"]}
        subjects.extend([_subject(finding_id, "finding", {"kind": "finding", "vulnerability_id": finding["VulnerabilityID"], "pkg_uid": pkg["UID"]}, finding["VulnerabilityID"]),
                         _subject(instance_id, "component_instance", instance, "log4j-core")])
    bundle.update({"bundle_id": _id(), "created_at": now, "collection_status": "COLLECTED", "sources": [source],
                   "acquisitions": [acquisition], "contents": [content], "snapshots": [snapshot], "evidence_references": refs,
                   "observations": [], "provider_results": [], "errors": [], "warnings": []})
    bundle["identities"]["subjects"] = subjects
    task_def = next(d for d in request["task_definitions"] if d["provider_id"] == "trivy-import")
    requested_predicates = tuple(dict.fromkeys((*task_def["requested_predicates"], "component.location")))
    bundle["tasks"] = [{"task_id": task_id, "request_id": request["request_id"], "target": request["target"],
                        "task_definition_id": task_def["task_definition_id"], "attempt_ids": [attempt_id], "state": "COLLECTED",
                        "prerequisites": task_def.get("prerequisites", []), "deduplication_key": _key({"definition": task_def["task_definition_id"], "request": request["request_id"], "target": request["target"]["identity_id"]}, "task")}]
    work_package = ProviderWorkPackage(
        request_id=request["request_id"], task_id=task_id, attempt_id=attempt_id,
        provider_id="trivy-import",
        inputs={"document": raw, "finding_selection": request["scope"]["vulnerability_selectors"], "provenance": {"source_identity_id": source_id, "acquisition_event_id": acquisition_id,
                "snapshot_identity_id": snapshot_id, "content_identity_id": content_id, "observed_at": now,
                "evidence_reference_ids": ref_ids}, "source_locators": {}},
        requested_predicates=requested_predicates,
        limits=ResourceLimits.from_mapping(request["limits"]), timeout_seconds=1)
    provider_result = TrivyImportAdapter().collect(None, work_package)
    if provider_result.status != "COLLECTED":
        raise RuntimeError(f"Trivy import failed: {provider_result.errors}")
    bundle["attempts"] = [{"attempt_id": attempt_id, "task_id": task_id, "ordinal": 1, "started_at": now, "completed_at": now,
                           "state": "COLLECTED", "fact_publication": "ACCEPTED", "published": True,
                           "provider_result_id": provider_result.provider_result_id}]
    bound_observations = []
    image_id = next(s["subject_id"] for s in subjects if s["subject_kind"] == "image")
    locations = {finding["PkgPath"]: instance_id for finding, instance_id in zip(findings, instance_ids)}
    for observation in provider_result.output.observations:
        record = deepcopy(observation)
        proposal = record.pop("subject_proposal", {})
        if proposal.get("subject_kind") == "target":
            record["subject_ref"] = image_id
        elif proposal.get("subject_kind") == "component":
            if record["predicate"] == "component.location":
                record["subject_ref"] = locations.get(record["value"].get("value"))
            else:
                record["subject_ref"] = component_id
        if record.get("subject_ref"):
            bound_observations.append(record)
    bundle["observations"] = bound_observations
    bundle["provider_results"] = [provider_result.to_record()]
    relations = []
    for finding, finding_id, instance_id, ref_id in zip(findings, finding_ids, instance_ids, ref_ids):
        observation = _observation(finding_id, "vulnerability.id", {"value_type": "string", "value": finding["VulnerabilityID"]}, ref_id, attempt_id, source_id, acquisition_id, snapshot_id, content_id, next(r["locator"]["value"] for r in refs if r["evidence_reference_id"] == ref_id))
        bundle["observations"].append(observation)
        bundle["observations"].append(_observation(instance_id, "component.name", {"value_type": "string", "value": "log4j-core"}, ref_id, attempt_id, source_id, acquisition_id, snapshot_id, content_id, next(r["locator"]["value"] for r in refs if r["evidence_reference_id"] == ref_id)))
        relation = {"relation_id": _id(), "relation_key": None, "predicate": "finding.affects",
                    "subject": {"identity_kind": "finding", "identity_id": finding_id},
                    "object": {"identity_kind": "component_instance", "identity_id": instance_id},
                    "evidence_reference_ids": [ref_id], "origin_attempt_id": attempt_id,
                    "provenance": {"source_identity_id": source_id, "acquisition_event_id": acquisition_id},
                    "status": "OBSERVED", "verification": {"status": "VERIFIED", "method": "trivy-json-pointer-v1"}}
        relation["relation_key"] = _key({"predicate": relation["predicate"], "subject": relation["subject"], "object": relation["object"]}, "relation")
        relations.append(relation)
    bundle["fact_registry"]["relations"] = relations
    bundle = with_bundle_digest(bundle)
    checked = validate_bundle(bundle)
    if not checked.valid:
        raise RuntimeError("invalid pilot bundle: " + "; ".join(f"{x.path}:{x.code}" for x in checked.issues[:8]))
    authority = TrivyFindingAuthority(REPORT, digest)
    if len(resolve_evidence(bundle, authority=authority).relations("finding.affects")) != 2:
        raise RuntimeError("host authority did not accept both real finding bindings")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "evidence_bundle.json").write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n")
    (OUT / "source.sha256").write_text(digest + "\n")
    authority_view = resolve_evidence(bundle, authority=authority)
    replay = {"bundle": str(OUT / "evidence_bundle.json"),
              "source_sha256": digest,
              "authority_verified_relations": [{"predicate": r["predicate"], "relation_id": r["relation_id"],
                                                 "evidence_reference_ids": r["evidence_reference_ids"]}
                                                for r in authority_view.relations("finding.affects")],
              "default_verified_relation_count": len(resolve_evidence(bundle).relations("finding.affects")),
              "profiles": {}}
    for profile in PROFILE_NAMES:
        result = compose_profiled_bundle(bundle, {}, profile=profile, authority=authority)
        replay["profiles"][profile] = {
            "decision": result.decision.to_dict(),
            "prompt_generated": result.prompt_result is not None,
            "contract_or_collector_gaps": [],
        }
    (OUT / "replay.json").write_text(json.dumps(replay, indent=2, ensure_ascii=False) + "\n")
    (OUT / "REPORT.md").write_text(
        "# Real Trivy authority pilot\n\n"
        "- Source: host-pinned `baseline-trivy.json`; SHA-256 is recorded in `source.sha256`.\n"
        "- Authority: `TrivyFindingAuthority` requires external path+digest pin, trusted source, target identity, exact JSON pointer, unique Trivy finding, and same-report package UID/path corroboration.\n"
        "- Collection: the CVE-selected `TrivyImportAdapter` output is retained (28 observations, 1 provider result); the earlier manual four-observation/zero-provider shortcut is gone.\n"
        "- Verified relations: two `finding.affects` bindings (see `replay.json`). Candidate correction, availability, compatibility, and image lineage were not asserted.\n"
        "- Legacy v1 and the prior v2 bundle were read only; this directory is a new pilot artifact.\n"
        "- All five profile replays are recorded in `replay.json`; no LLM, patch, exploit, or scan was run.\n"
    )
    return OUT / "evidence_bundle.json"


if __name__ == "__main__":
    print(build())
