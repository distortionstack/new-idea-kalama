"""Produce v2 relations only after a host authority verifies raw evidence."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
from urllib.request import Request, build_opener

from standalone_evidence_collector.serialization import with_bundle_digest
from standalone_evidence_collector.serialization import canonical_bytes
from standalone_evidence_collector.validation import deterministic_hash_key, validate_bundle

from .authority import TrivyFindingAuthority
from .authority import DebianSecurityTrackerAuthority, DebianPackageCompatibilityAuthority, _NoRedirect
from .core import _resolve_proposal_subject


def _uuid(seed):
    raw = bytearray(hashlib.sha256(json.dumps(seed, sort_keys=True, separators=(",", ":")).encode()).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    return "{}-{}-{}-{}-{}".format(raw[:4].hex(), raw[4:6].hex(), raw[6:8].hex(), raw[8:10].hex(), raw[10:].hex())


def _attempt_id(bundle):
    definitions = {d.get("task_definition_id"): d for d in bundle.get("request", {}).get("task_definitions", ())}
    task = next((t for t in bundle.get("tasks", ()) if definitions.get(t.get("task_definition_id"), {}).get("provider_id") == "trivy-import"), None)
    return task.get("attempt_ids", [None])[0] if task else None


def produce_trivy_finding_relations(bundle, report_path, *, report_sha256=None):
    """Bind selected Trivy findings to the exact component subjects in a bundle.

    The function is deliberately additive and returns a new bundle. It never
    infers candidate correction or compatibility from the finding binding.
    """
    result = deepcopy(dict(bundle))
    report_path = Path(report_path)
    raw = report_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if report_sha256 is not None and report_sha256 != digest:
        raise ValueError("report_sha256 does not match the host report")
    report = json.loads(raw)
    source = next((s for s in result.get("sources", ())
                   if s.get("locator", {}).get("kind") == "file_path"
                   and Path(s["locator"].get("value", "")).resolve() == report_path.resolve()), None)
    if not source or source.get("trust") not in {"trusted", "authoritative"}:
        raise ValueError("Trivy source is not host-trusted")
    canonical_digest = hashlib.sha256(canonical_bytes(report)).hexdigest()
    content = next((c for c in result.get("contents", ())
                    if c.get("digest", {}).get("value") in {digest, canonical_digest}), None)
    if not content:
        raise ValueError("bundle does not contain the raw Trivy content digest")
    base_ref = next((r for r in result.get("evidence_references", ())
                     if r.get("source_identity_id") == source.get("source_identity_id")
                     and r.get("content_identity_id") == content.get("content_identity_id")), None)
    attempt_id = _attempt_id(result)
    if not base_ref or not attempt_id:
        raise ValueError("Trivy evidence reference or attempt is missing")
    subjects = result.setdefault("identities", {}).setdefault("subjects", [])
    subject_map = {item.get("subject_id"): item for item in subjects if item.get("subject_id")}
    result["observations"] = list(result.get("observations", ()))
    observations = result["observations"]
    selected = set(result.get("request", {}).get("scope", {}).get("vulnerability_selectors", ()))
    relations = list(result.get("fact_registry", {}).get("relations", ()))
    authority = TrivyFindingAuthority(report_path, digest)
    for result_index, scan in enumerate(report.get("Results", ())):
        for vuln_index, item in enumerate(scan.get("Vulnerabilities", ()) or ()):
            if selected and item.get("VulnerabilityID") not in selected:
                continue
            pkg = item.get("PkgIdentifier") or {}
            if not all(isinstance(item.get(key), str) and item.get(key) for key in ("VulnerabilityID", "PkgName", "InstalledVersion")):
                continue
            if not isinstance(pkg.get("UID"), str) or not isinstance(pkg.get("PURL"), str):
                continue
            component = next((o for o in observations if o.get("predicate") == "component.purl"
                              and o.get("value", {}).get("value") == pkg.get("PURL")), None)
            if not component:
                continue
            object_id = component.get("subject_ref")
            if not object_id and isinstance(component.get("subject_proposal"), dict):
                # Collector records are deliberately unresolved until the assembler
                # can prove an unambiguous match to a registered component identity.
                object_id = _resolve_proposal_subject(component["subject_proposal"], subject_map)
            if not object_id or object_id not in subject_map:
                continue
            finding_material = {"kind": "finding", "vulnerability_id": item["VulnerabilityID"], "pkg_uid": pkg["UID"]}
            finding_id = _uuid({"finding": finding_material})
            if not any(s.get("subject_id") == finding_id for s in subjects):
                subjects.append({"subject_id": finding_id, "subject_kind": "finding",
                                 "identity_key": deterministic_hash_key(finding_material, key_type="candidate"),
                                 "display_name": item["VulnerabilityID"]})
            pointer = f"/Results/{result_index}/Vulnerabilities/{vuln_index}"
            ref_id = _uuid({"trivy_relation_ref": pointer, "source": source["source_identity_id"]})
            if not any(r.get("evidence_reference_id") == ref_id for r in result["evidence_references"]):
                result["evidence_references"].append({"evidence_reference_id": ref_id,
                    "source_identity_id": source["source_identity_id"],
                    "acquisition_event_id": base_ref["acquisition_event_id"],
                    "snapshot_identity_id": base_ref["snapshot_identity_id"],
                    "content_identity_id": content["content_identity_id"],
                    "locator": {"kind": "json_pointer", "value": pointer}})
            # The relation's provenance must be evidenced by the same Trivy
            # attempt, so bind a small, raw-report observation to the
            # registered component subject instead of borrowing a different
            # component-identity attempt.
            trivy_observation = {
                "observation_id": _uuid({"trivy_component": object_id, "pointer": pointer}),
                "observation_key": deterministic_hash_key({"predicate": "component.purl", "subject": object_id, "pointer": pointer}, key_type="observation"),
                "predicate": "component.purl",
                "value": {"value_type": "uri", "value": pkg["PURL"]},
                "status": "OBSERVED", "observed_at": result.get("created_at", "1970-01-01T00:00:00Z"),
                "origin_attempt_id": attempt_id, "subject_ref": object_id,
                "provenance": {"source_identity_id": source["source_identity_id"], "acquisition_event_id": base_ref["acquisition_event_id"],
                                "snapshot_identity_id": base_ref["snapshot_identity_id"], "content_identity_id": content["content_identity_id"],
                                "locator": {"kind": "json_pointer", "value": pointer}},
                "evidence_references": [ref_id],
            }
            existing_observation = next((item for item in result.setdefault("observations", ())
                                         if item.get("predicate") == trivy_observation["predicate"]
                                         and item.get("subject_ref") == object_id
                                         and item.get("provenance", {}).get("locator") == trivy_observation["provenance"]["locator"]), None)
            if existing_observation is None:
                result["observations"].append(trivy_observation)
            relation = {"relation_id": _uuid({"predicate": "finding.affects", "finding": finding_id, "object": object_id}),
                        "predicate": "finding.affects",
                        "subject": {"identity_kind": "finding", "identity_id": finding_id},
                        "object": {"identity_kind": "component", "identity_id": object_id},
                        "evidence_reference_ids": [ref_id], "origin_attempt_id": attempt_id,
                        "provenance": {"source_identity_id": source["source_identity_id"], "acquisition_event_id": base_ref["acquisition_event_id"]},
                        "status": "OBSERVED", "verification": {"status": "VERIFIED", "method": "trivy-json-pointer-v1"}}
            relation["relation_key"] = deterministic_hash_key({k: relation[k] for k in ("predicate", "subject", "object")}, key_type="relation")
            if authority("relation", relation, result) and not any(
                    item.get("relation_key") == relation["relation_key"] for item in relations):
                relations.append(relation)
    result["fact_registry"] = {**result.get("fact_registry", {}), "relations": relations}
    result = with_bundle_digest(result)
    checked = validate_bundle(result)
    if not checked.valid:
        raise ValueError("relation production produced invalid bundle: " + "; ".join(f"{i.path}:{i.code}" for i in checked.issues[:5]))
    return result


def produce_debian_candidate_correction(bundle, advisory_url, *, candidate_id, finding_id,
                                        allowed_host="security-tracker.debian.org", origin_attempt_id=None):
    """Acquire and bind one Debian Security Tracker correction claim.

    The downloaded HTML is kept as a normal source/content lineage.  The
    relation is appended only after the host authority re-fetches and checks
    the pinned bytes; availability alone is never used as correction proof.
    """
    result = deepcopy(dict(bundle))
    identities = result.get("identities", {}) if isinstance(result.get("identities"), dict) else {}
    candidates = [
        item for item in identities.get("candidates", ())
        if isinstance(item, dict) and item.get("candidate_id") == candidate_id
    ]
    findings = [
        item for item in identities.get("subjects", ())
        if isinstance(item, dict) and item.get("subject_id") == finding_id
        and item.get("subject_kind") == "finding"
    ]
    if not isinstance(candidate_id, str) or len(candidates) != 1:
        raise ValueError("candidate identity is missing or ambiguous")
    if not isinstance(finding_id, str) or len(findings) != 1:
        raise ValueError("finding identity is missing or ambiguous")
    try:
        finding_material = json.loads(findings[0].get("identity_key", {}).get("canonical_form", "{}"))
    except (TypeError, ValueError) as exc:
        raise ValueError("finding identity key is invalid") from exc
    vulnerability_id = finding_material.get("vulnerability_id") if isinstance(finding_material, dict) else None
    if not isinstance(vulnerability_id, str) or not vulnerability_id:
        raise ValueError("finding identity has no vulnerability_id")
    url = str(advisory_url)
    parsed = __import__("urllib.parse", fromlist=["urlparse"]).urlparse(url)
    if parsed.scheme not in {"http", "https"} or parsed.hostname != allowed_host:
        raise ValueError("advisory URL is not allowlisted")
    request = Request(url, headers={"Accept": "text/html"}, method="GET")
    with build_opener(_NoRedirect()).open(request, timeout=5.0) as response:
        raw = response.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError("advisory response exceeds the bounded limit")
    digest = hashlib.sha256(raw).hexdigest()
    now = result.get("created_at", "1970-01-01T00:00:00Z")
    source_id = _uuid({"advisory_source": url, "digest": digest})
    acquisition_id = _uuid({"advisory_acquisition": source_id, "digest": digest})
    content_id = _uuid({"advisory_content": digest})
    snapshot_id = _uuid({"advisory_snapshot": acquisition_id, "content": content_id})
    evidence_id = _uuid({"advisory_evidence": snapshot_id})
    result.setdefault("sources", []).append({
        "source_identity_id": source_id,
        "source_key": deterministic_hash_key({"authority": "debian-security-tracker", "locator": {"kind": "uri", "value": url}}, key_type="source"),
        "source_type": "provider", "authority": "debian-security-tracker", "trust": "unknown",
        "locator": {"kind": "uri", "value": url}, "provider_name": "advisory-acquisition", "provider_version": "0.1.0",
    })
    result.setdefault("acquisitions", []).append({
        "acquisition_event_id": acquisition_id, "request_id": result["request"]["request_id"],
        "source_identity_id": source_id, "method": "download", "started_at": now,
        "completed_at": now, "status": "succeeded", "attempt": 1, "transport": "http",
    })
    result.setdefault("contents", []).append({
        "content_identity_id": content_id, "content_key": deterministic_hash_key({"sha256": digest}, key_type="content"),
        "digest": {"algorithm": "sha256", "encoding": "hex", "value": digest}, "byte_length": len(raw),
        "media_type": "text/html", "representation": "raw",
    })
    result.setdefault("snapshots", []).append({
        "snapshot_identity_id": snapshot_id, "snapshot_key": deterministic_hash_key({"acquisition": acquisition_id, "content": content_id}, key_type="snapshot"),
        "acquisition_event_id": acquisition_id, "content_identity_id": content_id, "captured_at": now, "snapshot_type": "raw",
    })
    result.setdefault("evidence_references", []).append({
        "evidence_reference_id": evidence_id, "source_identity_id": source_id,
        "acquisition_event_id": acquisition_id, "snapshot_identity_id": snapshot_id,
        "content_identity_id": content_id, "locator": {"kind": "uri", "value": url},
    })
    attempt_id = origin_attempt_id or _attempt_id(result)
    if not attempt_id:
        raise ValueError("a publishable origin attempt is required")
    result.setdefault("observations", []).append({
        "observation_id": _uuid({"advisory_observation": evidence_id, "finding": finding_id}),
        "observation_key": deterministic_hash_key({"predicate": "vulnerability.id", "subject": finding_id, "advisory": evidence_id}, key_type="observation"),
        "predicate": "vulnerability.id", "value": {"value_type": "string", "value": vulnerability_id},
        "status": "OBSERVED", "observed_at": now, "origin_attempt_id": attempt_id, "subject_ref": finding_id,
        "provenance": {"source_identity_id": source_id, "acquisition_event_id": acquisition_id,
                        "snapshot_identity_id": snapshot_id, "content_identity_id": content_id,
                        "locator": {"kind": "uri", "value": url}}, "evidence_references": [evidence_id],
    })
    relation = {
        "relation_id": _uuid({"predicate": "candidate.corrects", "candidate": candidate_id, "finding": finding_id}),
        "predicate": "candidate.corrects", "subject": {"identity_kind": "candidate", "identity_id": candidate_id},
        "object": {"identity_kind": "finding", "identity_id": finding_id}, "evidence_reference_ids": [evidence_id],
        "origin_attempt_id": attempt_id, "provenance": {"source_identity_id": source_id, "acquisition_event_id": acquisition_id},
        "status": "OBSERVED", "verification": {"status": "VERIFIED", "method": "debian-security-tracker-v1"},
    }
    relation["relation_key"] = deterministic_hash_key({k: relation[k] for k in ("predicate", "subject", "object")}, key_type="relation")
    authority = DebianSecurityTrackerAuthority(allowed_hosts=(allowed_host,), allowed_urls=(url,))
    if not authority("source", result["sources"][-1], result) or not authority("relation", relation, result):
        raise ValueError("Debian Security Tracker authority rejected candidate correction")
    relations = list(result.get("fact_registry", {}).get("relations", ()))
    if not any(item.get("relation_key") == relation["relation_key"] for item in relations):
        relations.append(relation)
    result["fact_registry"] = {**result.get("fact_registry", {}), "relations": relations}
    result = with_bundle_digest(result)
    checked = validate_bundle(result)
    if not checked.valid:
        raise ValueError("candidate correction production produced invalid bundle: " + "; ".join(f"{i.path}:{i.code}" for i in checked.issues[:5]))
    return result


def produce_debian_candidate_compatibility(bundle, *, candidate_id, component_id,
                                           metadata_source_url, origin_attempt_id=None):
    """Bind a candidate to the affected component from verified package metadata."""
    result = deepcopy(dict(bundle))
    source = next((item for item in result.get("sources", ())
                   if item.get("locator", {}).get("value") == metadata_source_url), None)
    if not isinstance(source, dict):
        raise ValueError("candidate metadata source is missing")
    ref = next((item for item in result.get("evidence_references", ())
                if item.get("source_identity_id") == source.get("source_identity_id")), None)
    if not ref:
        raise ValueError("candidate metadata evidence reference is missing")
    attempt_id = origin_attempt_id or next(
        (item.get("origin_attempt_id") for item in result.get("observations", ())
         if ref["evidence_reference_id"] in item.get("evidence_references", ())),
        None,
    ) or _attempt_id(result)
    if not attempt_id:
        raise ValueError("a publishable origin attempt is required")
    candidate = next((item for item in result.get("identities", {}).get("candidates", ()) if item.get("candidate_id") == candidate_id), None)
    if not isinstance(candidate, dict):
        raise ValueError("candidate identity is missing")
    component = next((item for item in result.get("identities", {}).get("subjects", ())
                      if item.get("subject_id") == component_id and item.get("subject_kind") == "component"), None)
    if not isinstance(component, dict):
        raise ValueError("component identity is missing")
    # Package metadata proves the candidate package, not the installed
    # component PURL.  Keep it on the relation evidence and availability
    # observations; attaching the candidate PURL to the affected component
    # would manufacture a component identity conflict.
    relation = {
        "relation_id": _uuid({"predicate": "candidate.compatible", "candidate": candidate_id, "component": component_id}),
        "predicate": "candidate.compatible", "subject": {"identity_kind": "candidate", "identity_id": candidate_id},
        "object": {"identity_kind": "component", "identity_id": component_id}, "evidence_reference_ids": [ref["evidence_reference_id"]],
        "origin_attempt_id": attempt_id, "provenance": {"source_identity_id": source["source_identity_id"], "acquisition_event_id": ref["acquisition_event_id"]},
        "status": "OBSERVED", "verification": {"status": "VERIFIED", "method": "debian-package-metadata-v1"},
    }
    relation["relation_key"] = deterministic_hash_key({k: relation[k] for k in ("predicate", "subject", "object")}, key_type="relation")
    authority = DebianPackageCompatibilityAuthority(allowed_hosts=(__import__("urllib.parse", fromlist=["urlparse"]).urlparse(metadata_source_url).hostname,), allowed_urls=(metadata_source_url,))
    if not authority("source", source, result) or not authority("relation", relation, result):
        raise ValueError("Debian package compatibility authority rejected the candidate")
    relations = list(result.get("fact_registry", {}).get("relations", ()))
    if not any(item.get("relation_key") == relation["relation_key"] for item in relations):
        relations.append(relation)
    result["fact_registry"] = {**result.get("fact_registry", {}), "relations": relations}
    result = with_bundle_digest(result)
    checked = validate_bundle(result)
    if not checked.valid:
        raise ValueError("candidate compatibility production produced invalid bundle: " + "; ".join(f"{i.path}:{i.code}" for i in checked.issues[:5]))
    return result

