import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))

from standalone_evidence_collector.validation import validate_bundle

TARGETS = [
    "standalone_patch_assist/artifacts/os-package-real-pilot-v2/evidence_bundle.json",
    "standalone_patch_assist/artifacts/os-package-real-pilot-relations-v2/evidence_bundle.json",
    "standalone_patch_assist/artifacts/real-trivy-pilot-v2/evidence_bundle.json",
]


def describe(rel):
    path = ROOT / rel
    bundle = json.loads(path.read_text(encoding="utf-8"))
    validation = validate_bundle(bundle)
    print("=" * 80)
    print("ARTIFACT", rel)
    print("valid", validation.valid, "issues", [(i.path, i.code, i.message) for i in validation.issues[:10]])
    print("contract_version", bundle.get("contract_version"), "schema", bundle.get("schema"))
    print("bundle_id", bundle.get("bundle_id"))
    print("collection_status", bundle.get("collection_status"))
    print("request_id", bundle.get("request", {}).get("request_id"))
    print("target", json.dumps(bundle.get("request", {}).get("target"), sort_keys=True))
    print("target_reference", json.dumps(bundle.get("request", {}).get("target_reference"), sort_keys=True))
    print("scope", json.dumps(bundle.get("request", {}).get("scope"), sort_keys=True))
    print("task_definitions", json.dumps(bundle.get("request", {}).get("task_definitions"), sort_keys=True))
    print("tasks", json.dumps(bundle.get("tasks"), sort_keys=True))
    print("attempts", json.dumps([{k: a.get(k) for k in ("attempt_id", "task_id", "state", "fact_publication")} for a in bundle.get("attempts", [])], sort_keys=True))
    print("sources")
    for s in bundle.get("sources", []):
        print("  ", json.dumps({k: s.get(k) for k in ("source_identity_id", "source_type", "trust", "locator", "provider_name")}, sort_keys=True))
    print("contents")
    for c in bundle.get("contents", []):
        print("  ", json.dumps({k: c.get(k) for k in ("content_identity_id", "digest", "byte_length", "media_type", "representation")}, sort_keys=True))
    print("evidence_references")
    for r in bundle.get("evidence_references", []):
        print("  ", json.dumps({k: r.get(k) for k in ("evidence_reference_id", "source_identity_id", "content_identity_id", "locator")}, sort_keys=True))
    print("observations", len(bundle.get("observations", [])))
    for o in bundle.get("observations", []):
        print("  ", o.get("predicate"), json.dumps(o.get("value"), sort_keys=True), "subj", o.get("subject_ref"), "proposal", o.get("subject_proposal"), "refs", o.get("evidence_references"))
    print("identities.subjects")
    for s in bundle.get("identities", {}).get("subjects", []):
        print("  ", json.dumps({k: s.get(k) for k in ("subject_id", "subject_kind", "display_name", "identity_key", "attributes", "component_identity_group")}, sort_keys=True))
    print("identities.candidates")
    for c in bundle.get("identities", {}).get("candidates", []):
        print("  ", json.dumps(c, sort_keys=True))
    print("relations", len(bundle.get("fact_registry", {}).get("relations", [])))
    for r in bundle.get("fact_registry", {}).get("relations", []):
        print("  ", json.dumps({k: r.get(k) for k in ("predicate", "subject", "object", "evidence_reference_ids", "origin_attempt_id", "status", "verification")}, sort_keys=True))
    print("provider_results", len(bundle.get("provider_results", [])))
    for p in bundle.get("provider_results", []):
        print("  ", p.get("provider_id") if isinstance(p, dict) else p)
    print("consumer_readiness/gates keys", [k for k in bundle if "gate" in k or "readiness" in k or "coverage" in k or "conflict" in k])


for target in TARGETS:
    describe(target)
