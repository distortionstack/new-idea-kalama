import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))

from standalone_evidence_collector.validation import validate_bundle
from standalone_patch_assist.assembler.authority import (
    DebianPackageCompatibilityAuthority,
    DebianSecurityTrackerAuthority,
    PackageAvailabilityAuthority,
    TrivyFindingAuthority,
)
from standalone_patch_assist.assembler.resolution import resolve_evidence
from standalone_patch_assist.profile_pipeline import PROFILE_NAMES, compose_profiled_bundle

MAIN = ROOT / "standalone_patch_assist/artifacts/os-package-real-pilot-relations-v2"
MAIN_BUNDLE = MAIN / "evidence_bundle.json"
MAIN_REPLAY = MAIN / "replay.json"
BASE_BUNDLE = ROOT / "standalone_patch_assist/artifacts/os-package-real-pilot-v2/evidence_bundle.json"
NONCVE = ROOT / "standalone_patch_assist/artifacts/real-trivy-pilot-v2"
NONCVE_BUNDLE = NONCVE / "evidence_bundle.json"
NONCVE_REPLAY = NONCVE / "replay.json"
COLLECTED = ROOT / "standalone_patch_assist/artifacts/agent_runs/integration_tester/baseline_collection/evidence_bundle.json"
INPUTS = ROOT / "research/viper_ra_runs/default-20261217T190554Z/inputs"

failures = []
defects = []


def check(name, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    print(f"[{status}] {name}" + (f" :: {detail}" if detail else ""))
    if not condition:
        failures.append((name, detail))


def defect_check(name, healthy, detail=""):
    status = "PASS" if healthy else "DEFECT-CONFIRMED"
    print(f"[{status}] {name}" + (f" :: {detail}" if detail else ""))
    if not healthy:
        defects.append((name, detail))


def expected_matches(actual, expected, key):
    return key not in expected or actual.get(key) == expected.get(key)


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def relation_counts(view):
    return {
        predicate: len(view.relations(predicate))
        for predicate in ("finding.affects", "candidate.corrects", "candidate.compatible")
    }


def summarize_bundle(label, path):
    bundle = load(path)
    validation = validate_bundle(bundle)
    print(f"--- {label}: {path.relative_to(ROOT)} ---")
    print("valid:", validation.valid, "issues:", [(i.path, i.code) for i in validation.issues[:5]])
    print("bundle_id:", bundle.get("bundle_id"), "contract:", bundle.get("contract_version"), "status:", bundle.get("collection_status"))
    print("observations:", len(bundle.get("observations", [])), "provider_results:", len(bundle.get("provider_results", [])), "relations:", len(bundle.get("fact_registry", {}).get("relations", [])), "warnings:", len(bundle.get("warnings", [])))
    print("sources:", [(s.get("trust"), s.get("locator", {}).get("kind"), s.get("locator", {}).get("value")) for s in bundle.get("sources", [])])
    print("content digests:", [(c.get("byte_length"), c.get("digest", {}).get("value")) for c in bundle.get("contents", [])])
    return bundle, validation


def main():
    main_bundle, main_validation = summarize_bundle("MAIN CVE-2021-2163", MAIN_BUNDLE)
    noncve_bundle, noncve_validation = summarize_bundle("NON-CVE CVE-2021-44228", NONCVE_BUNDLE)
    base_bundle, base_validation = summarize_bundle("BASE (no relations)", BASE_BUNDLE)
    collected_bundle, collected_validation = summarize_bundle("NEW OFFLINE COLLECTION", COLLECTED)

    check("main bundle valid", main_validation.valid)
    check("non-CVE bundle valid", noncve_validation.valid)
    check("base bundle valid", base_validation.valid)
    check("fresh offline collection bundle valid", collected_validation.valid)

    print("\n=== Evidence Collection / Acquisition stage ===")
    print("collected tasks:", [(t.get("state"), t.get("task_definition_id")) for t in collected_bundle.get("tasks", [])])
    print("collected task_definitions providers:", [d.get("provider_id") for d in collected_bundle.get("request", {}).get("task_definitions", [])])
    print("collected attempts:", [(a.get("state"), a.get("fact_publication")) for a in collected_bundle.get("attempts", [])])
    print("collected provider results:", [(p.get("provider_name"), p.get("status"), [e.get("message") for e in p.get("errors", ())]) for p in collected_bundle.get("provider_results", [])])
    print("main stored provider results:", [(p.get("provider_name"), p.get("status"), [e.get("message") for e in p.get("errors", ())]) for p in main_bundle.get("provider_results", [])])
    print("collected predicate counts:", {p: sum(1 for o in collected_bundle.get("observations", []) if o.get("predicate") == p) for p in sorted({o.get("predicate") for o in collected_bundle.get("observations", [])})})
    check("fresh collection has no verified relations", len(collected_bundle.get("fact_registry", {}).get("relations", [])) == 0)
    check("fresh collection kept provider results", len(collected_bundle.get("provider_results", [])) == 4, str(len(collected_bundle.get("provider_results", []))))
    check("fresh collection status PARTIAL (missing repository)", collected_bundle.get("collection_status") == "PARTIAL", str(collected_bundle.get("collection_status")))
    check("fresh collection source count 2", len(collected_bundle.get("sources", [])) == 2, str(len(collected_bundle.get("sources", []))))
    ci_result = next(p for p in collected_bundle.get("provider_results", ()) if p.get("provider_name") == "component-identity")
    main_ci_result = next(p for p in main_bundle.get("provider_results", ()) if p.get("provider_name") == "component-identity")
    defect_check(
        "component-identity provider completes on the real Debian target",
        ci_result.get("status") == "COLLECTED",
        f"fresh status={ci_result.get('status')} error={[e.get('message') for e in ci_result.get('errors', ())]}; stored main status={main_ci_result.get('status')}",
    )

    print("\n=== Authority stage ===")
    trivy_source = next(s for s in main_bundle["sources"] if s["locator"]["kind"] == "file_path" and s["locator"]["value"].endswith("trivy_report.json"))
    trivy_content = next(c for c in main_bundle["contents"] if c["content_identity_id"] == next(r["content_identity_id"] for r in main_bundle["evidence_references"] if r["source_identity_id"] == trivy_source["source_identity_id"]))
    trivy_digest = trivy_content["digest"]["value"]
    report_path = Path(trivy_source["locator"]["value"])
    raw = report_path.read_bytes()
    parsed = json.loads(raw)
    from standalone_evidence_collector.serialization import canonical_bytes
    canonical = canonical_bytes(parsed)
    print("main trivy report raw sha256:", hashlib.sha256(raw).hexdigest(), "canonical:", hashlib.sha256(canonical).hexdigest(), "bundle:", trivy_digest, "raw_len:", len(raw), "canonical_len:", len(canonical), "bundle_len:", trivy_content["byte_length"])
    check("main Trivy content digest matches raw or canonical report", trivy_digest in {hashlib.sha256(raw).hexdigest(), hashlib.sha256(canonical).hexdigest()})
    trivy_authority = TrivyFindingAuthority(report_path, trivy_digest)

    noncve_source = next(s for s in noncve_bundle["sources"] if s["locator"]["kind"] == "file_path")
    noncve_content = next(c for c in noncve_bundle["contents"] if c["content_identity_id"] == next(r["content_identity_id"] for r in noncve_bundle["evidence_references"] if r["source_identity_id"] == noncve_source["source_identity_id"]))
    noncve_path = Path(noncve_source["locator"]["value"])
    noncve_digest = noncve_content["digest"]["value"]
    noncve_raw_digest = hashlib.sha256(noncve_path.read_bytes()).hexdigest()
    print("non-CVE trivy source:", noncve_path, "raw sha256:", noncve_raw_digest, "bundle:", noncve_digest)
    check("non-CVE source digest matches host file", noncve_raw_digest == noncve_digest)
    noncve_authority = TrivyFindingAuthority(noncve_path, noncve_digest)

    print("default resolve (main):", relation_counts(resolve_evidence(main_bundle)))
    print("trivy-only resolve (main):", relation_counts(resolve_evidence(main_bundle, authority=trivy_authority)))
    check("default resolver rejects stored relations (main)", relation_counts(resolve_evidence(main_bundle)) == {"finding.affects": 0, "candidate.corrects": 0, "candidate.compatible": 0})
    check("real TrivyFindingAuthority accepts main finding.affects", relation_counts(resolve_evidence(main_bundle, authority=trivy_authority))["finding.affects"] == 1)
    check("real TrivyFindingAuthority rejects main candidate relations", relation_counts(resolve_evidence(main_bundle, authority=trivy_authority))["candidate.corrects"] == 0 and relation_counts(resolve_evidence(main_bundle, authority=trivy_authority))["candidate.compatible"] == 0)

    print("default resolve (non-CVE):", relation_counts(resolve_evidence(noncve_bundle)))
    print("trivy resolve (non-CVE):", relation_counts(resolve_evidence(noncve_bundle, authority=noncve_authority)))
    check("default resolver rejects stored relations (non-CVE)", relation_counts(resolve_evidence(noncve_bundle)) == {"finding.affects": 0, "candidate.corrects": 0, "candidate.compatible": 0})
    check("real TrivyFindingAuthority accepts non-CVE finding.affects x2", relation_counts(resolve_evidence(noncve_bundle, authority=noncve_authority))["finding.affects"] == 2)

    # Live host re-fetch of the two Debian sources used by the stored VERIFIED relations.
    advisory_url = "https://security-tracker.debian.org/tracker/CVE-2021-2163"
    snapshot_url = "https://snapshot.debian.org/file/51aae9ee9d65179e8660c9728be26d7f5bb9fc93/ee8ec71443d7b687cd244e784b4014b49b65a08ceb531466f530f7aa47ffe9ff"
    debian_corrects = DebianSecurityTrackerAuthority(allowed_hosts=("security-tracker.debian.org",), allowed_urls=(advisory_url,))
    debian_compatible = DebianPackageCompatibilityAuthority(allowed_hosts=("snapshot.debian.org",), allowed_urls=(snapshot_url,))
    availability_authority = PackageAvailabilityAuthority(allowed_hosts=("snapshot.debian.org",), allowed_urls=(snapshot_url,))

    def composite(kind, record, bundle):
        for authority in (trivy_authority, debian_corrects, debian_compatible, availability_authority):
            try:
                if authority(kind, record, bundle) is True:
                    return True
            except Exception:
                pass
        return False

    main_view = resolve_evidence(main_bundle, authority=composite)
    print("real host-authority resolve (main):", relation_counts(main_view))
    check("real host authorities accept all three main relations", relation_counts(main_view) == {"finding.affects": 1, "candidate.corrects": 1, "candidate.compatible": 1})
    main_availability = {cid: list(main_view.candidate_availability(cid)) for cid in ("469670cd-637d-4b7b-9c6a-5c64663aa49c", "605be4b9-1ccf-4999-850f-5ab7f764bce2")}
    print("main candidate availability:", main_availability)
    check("real PackageAvailabilityAuthority accepts fixed candidate availability only", main_availability["605be4b9-1ccf-4999-850f-5ab7f764bce2"] == ["afc2c044-3341-4283-aad6-3f63743e551d"] and main_availability["469670cd-637d-4b7b-9c6a-5c64663aa49c"] == [])

    print("\n=== Stored relation evidence references ===")
    replay = load(MAIN_REPLAY)
    for predicate, items in replay["verified_relations"].items():
        for item in items:
            actual = main_view.relations(predicate, subject=item["subject"]["identity_id"], object=item["object"]["identity_id"])
            print(predicate, item["relation_id"], "subject:", item["subject"]["identity_id"], "object:", item["object"]["identity_id"], "refs:", item["evidence_reference_ids"], "accepted:", len(actual))
            check(f"stored {predicate} relation accepted with exact evidence ref", len(actual) == 1 and actual[0]["evidence_reference_ids"] == item["evidence_reference_ids"])

    print("\n=== Negative / mutation checks ===")
    wrong_digest = TrivyFindingAuthority(report_path, "0" * 64)
    check("Trivy authority rejects wrong digest", relation_counts(resolve_evidence(main_bundle, authority=wrong_digest))["finding.affects"] == 0)

    bad_ref_bundle = copy.deepcopy(main_bundle)
    finding_rel = next(r for r in bad_ref_bundle["fact_registry"]["relations"] if r["predicate"] == "finding.affects")
    finding_rel["evidence_reference_ids"] = ["54554e8e-6220-4d9b-b873-ddb2fc1591e2"]
    check("resolver rejects relation whose evidence ref provenance mismatches", len(resolve_evidence(bad_ref_bundle, authority=composite).relations("finding.affects")) == 0)

    bad_cve_bundle = copy.deepcopy(main_bundle)
    finding_subject = next(s for s in bad_cve_bundle["identities"]["subjects"] if s["subject_kind"] == "finding")
    material = json.loads(finding_subject["identity_key"]["canonical_form"])
    material["vulnerability_id"] = "CVE-2021-44228"
    finding_subject["identity_key"]["canonical_form"] = json.dumps(material, sort_keys=True, separators=(",", ":"))
    cve_mutated_ok = relation_counts(resolve_evidence(bad_cve_bundle, authority=composite))["candidate.corrects"]
    print("candidate.corrects after changing finding CVE -> CVE-2021-44228:", cve_mutated_ok)
    defect_check("DebianSecurityTrackerAuthority generalizes across CVE IDs", cve_mutated_ok == 1, f"accepted relations after mutation: {cve_mutated_ok} (expected 1 for generalized authority)")

    bad_version_bundle = copy.deepcopy(main_bundle)
    fixed_candidate = next(c for c in bad_version_bundle["identities"]["candidates"] if c["candidate_id"] == "605be4b9-1ccf-4999-850f-5ab7f764bce2")
    fixed_candidate["version"] = "8u999-b99-1+deb9u1"
    ck = json.loads(fixed_candidate["candidate_key"]["canonical_form"])
    ck["version"] = "8u999-b99-1+deb9u1"
    ck["purl"] = "pkg:deb/debian/openjdk-8-jre-headless@8u999-b99-1+deb9u1?arch=amd64&distro=debian-9.1"
    fixed_candidate["candidate_key"]["canonical_form"] = json.dumps(ck, sort_keys=True, separators=(",", ":"))
    version_mutated_ok = relation_counts(resolve_evidence(bad_version_bundle, authority=composite))["candidate.corrects"]
    print("candidate.corrects after changing candidate version:", version_mutated_ok)
    defect_check("DebianSecurityTrackerAuthority generalizes across candidate versions", version_mutated_ok == 1, f"accepted relations after mutation: {version_mutated_ok} (expected 1 for generalized authority)")

    bad_name_bundle = copy.deepcopy(main_bundle)
    fixed_candidate_name = next(c for c in bad_name_bundle["identities"]["candidates"] if c["candidate_id"] == "605be4b9-1ccf-4999-850f-5ab7f764bce2")
    fixed_candidate_name["name"] = "openjdk-11-jre-headless"
    defect_check("DebianSecurityTrackerAuthority generalizes across package names", relation_counts(resolve_evidence(bad_name_bundle, authority=composite))["candidate.corrects"] == 1, "changed package name rejects even with matched synthetic authority source")

    print("\n=== Research profile replay (main, real host authorities) ===")
    main_results = {}
    for profile in PROFILE_NAMES:
        result = compose_profiled_bundle(main_bundle, {}, profile=profile, authority=composite)
        main_results[profile] = result
        expected = replay["profiles"][profile]
        d = result.decision.to_dict()
        print(profile, "status:", d["status"], "strategy:", d.get("research_strategy_id"), "mechanism:", d.get("execution_mechanism_id"), "rules:", d.get("applied_rule_ids"), "prompt:", result.prompt_result is not None)
        check(f"main profile {profile} matches stored status", d["status"] == expected["status"], f"expected {expected['status']} actual {d['status']}")
        check(f"main profile {profile} matches stored strategy/mechanism", expected_matches(d, expected, "research_strategy_id") and expected_matches(d, expected, "execution_mechanism_id"), f"expected strategy={expected.get('research_strategy_id')} mechanism={expected.get('execution_mechanism_id')} actual strategy={d.get('research_strategy_id')} mechanism={d.get('execution_mechanism_id')}")
        check(f"main profile {profile} prompt generation matches stored", (result.prompt_result is not None) == expected.get("prompt_generated"))
    prompt_text = f"MODE: {main_results['self_patch'].prompt_result.mode}\n\n{main_results['self_patch'].prompt_result.prompt}".encode()
    stored_prompt = (MAIN / "final_prompt_self_patch/final_prompt.txt").read_bytes()
    print("main self_patch prompt sha256:", hashlib.sha256(prompt_text).hexdigest(), "stored:", hashlib.sha256(stored_prompt).hexdigest())
    check("main self_patch regenerated prompt is byte-identical to stored final_prompt.txt", prompt_text == stored_prompt)
    check("main final prompt count = 1", sum(1 for r in main_results.values() if r.prompt_result is not None) == 1)

    print("\n=== Research profile replay (non-CVE, real Trivy authority) ===")
    noncve_replay = load(NONCVE_REPLAY)
    for profile in PROFILE_NAMES:
        result = compose_profiled_bundle(noncve_bundle, {}, profile=profile, authority=noncve_authority)
        expected = noncve_replay["profiles"][profile]["decision"]
        d = result.decision.to_dict()
        print(profile, "status:", d["status"], "strategy:", d.get("research_strategy_id"), "mechanism:", d.get("execution_mechanism_id"), "rules:", d.get("applied_rule_ids"), "prompt:", result.prompt_result is not None)
        check(f"non-CVE profile {profile} matches stored status", d["status"] == expected["status"], f"expected {expected['status']} actual {d['status']}")
        check(f"non-CVE profile {profile} matches stored strategy/mechanism", expected_matches(d, expected, "research_strategy_id") and expected_matches(d, expected, "execution_mechanism_id"), f"expected strategy={expected.get('research_strategy_id')} mechanism={expected.get('execution_mechanism_id')} actual strategy={d.get('research_strategy_id')} mechanism={d.get('execution_mechanism_id')}")
        check(f"non-CVE profile {profile} prompt generation matches stored", (result.prompt_result is not None) == noncve_replay["profiles"][profile]["prompt_generated"])
        check(f"non-CVE profile {profile} rules match stored", list(d.get("applied_rule_ids") or ()) == list(expected.get("applied_rule_ids") or ()), f"expected {expected.get('applied_rule_ids')} actual {list(d.get('applied_rule_ids') or ())}")

    print("\n=== Final Prompt readiness (main self_patch composer) ===")
    assembled = main_results["self_patch"]
    print("manifest generation_readiness:", json.dumps(assembled.manifest.get("generation_readiness"), sort_keys=True))
    check("main self_patch generation readiness READY", assembled.manifest["generation_readiness"]["status"] == "READY")
    print("prompt contains SYSTEM RESEARCH DECISION:", "SYSTEM RESEARCH DECISION" in assembled.prompt_result.prompt)
    print("prompt length:", len(assembled.prompt_result.prompt))
    check("main self_patch prompt is PATCH_GENERATION", assembled.prompt_result.mode == "PATCH_GENERATION")
    check("main self_patch prompt cites SELF-OS-01", "SELF-OS-01" in assembled.prompt_result.prompt)

    print("\n=== Static hardening findings ===")
    authority_text = (ROOT / "standalone_patch_assist/assembler/authority.py").read_text(encoding="utf-8")
    producer_text = (ROOT / "standalone_patch_assist/assembler/relation_producer.py").read_text(encoding="utf-8")
    for lineno, line in enumerate(authority_text.splitlines(), 1):
        if 201 <= lineno <= 203 or lineno == 334:
            print(f"authority.py:{lineno}: {line.strip()}")
    for lineno, line in enumerate(producer_text.splitlines(), 1):
        if lineno == 199:
            print(f"relation_producer.py:{lineno}: {line.strip()}")
    defect_check(
        "DebianSecurityTrackerAuthority avoids hardcoded CVE/package/version/distribution",
        not ('cve == "CVE-2021-2163"' in authority_text and 'version == "8u292-b10-0+deb9u1"' in authority_text and '"stretch" in text' in authority_text),
        "authority.py:201-203",
    )
    defect_check(
        "relation producer avoids hardcoded CVE observation value",
        '"value": {"value_type": "string", "value": "CVE-2021-2163"}' not in producer_text,
        "relation_producer.py:199",
    )
    defect_check(
        "TrivyFindingAuthority accepts Trivy PkgName for namespaced Maven components",
        'component.get("name") is None or component.get("name") == item.get("PkgName")' not in authority_text,
        "authority.py:334 compares component.name (log4j-core) with Trivy PkgName (org.apache.logging.log4j:log4j-core)",
    )

    print("\n=== SUMMARY ===")
    print("failures:", "NONE" if not failures else f"{len(failures)} FAILED")
    print("defects confirmed:", "NONE" if not defects else len(defects))
    for name, detail in failures:
        print("FAILED:", name, detail)
    for name, detail in defects:
        print("DEFECT:", name, detail)
    return 0 if not failures and not defects else 1


if __name__ == "__main__":
    raise SystemExit(main())
