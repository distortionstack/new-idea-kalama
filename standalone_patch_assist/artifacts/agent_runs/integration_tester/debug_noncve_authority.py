import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))

from standalone_patch_assist.assembler.authority import TrivyFindingAuthority

bundle = json.loads((ROOT / "standalone_patch_assist/artifacts/real-trivy-pilot-v2/evidence_bundle.json").read_text())
source = bundle["sources"][0]
content = bundle["contents"][0]
path = Path(source["locator"]["value"])
digest = content["digest"]["value"]
print("path", path, "exists", path.exists())
print("raw sha", hashlib.sha256(path.read_bytes()).hexdigest(), "digest", digest)
from standalone_evidence_collector.serialization import canonical_bytes
report = json.loads(path.read_bytes())
print("canonical sha", hashlib.sha256(canonical_bytes(report)).hexdigest())
print("ArtifactName", report.get("ArtifactName"), "requested", bundle["request"]["target_reference"]["requested_reference"])
print("ArtifactID", report.get("ArtifactID"), "expected", bundle["request"]["target_reference"].get("expected_image_identity"))
print("ArtifactType", report.get("ArtifactType"))
subjects = {s["subject_id"]: s for s in bundle["identities"]["subjects"]}
refs = {r["evidence_reference_id"]: r for r in bundle["evidence_references"]}
contents = {c["content_identity_id"]: c for c in bundle["contents"]}
sources = {s["source_identity_id"]: s for s in bundle["sources"]}
acquisitions = {a["acquisition_event_id"]: a for a in bundle["acquisitions"]}
for rel in bundle["fact_registry"]["relations"]:
    print("REL", rel["predicate"], rel["subject"], rel["object"], rel["evidence_reference_ids"], rel["origin_attempt_id"])
    ref = refs[rel["evidence_reference_ids"][0]]
    print("  ref", ref)
    src = sources[ref["source_identity_id"]]
    acq = acquisitions[ref["acquisition_event_id"]]
    print("  source trust", src.get("trust"), "locator", src.get("locator"), "acq", acq.get("status"), acq.get("source_identity_id") == ref["source_identity_id"])
    print("  content digest", contents[ref["content_identity_id"]]["digest"]["value"], "match", contents[ref["content_identity_id"]]["digest"]["value"] in {digest})
    loc = ref["locator"]
    match = re.fullmatch(r"/Results/(0|[1-9][0-9]*)/Vulnerabilities/(0|[1-9][0-9]*)", loc["value"])
    print("  locator", loc, "match", bool(match))
    result = report["Results"][int(match[1])]
    item = result["Vulnerabilities"][int(match[2])]
    pkg = item["PkgIdentifier"]
    print("  item", {k: item.get(k) for k in ("VulnerabilityID", "PkgName", "InstalledVersion", "PkgPath")}, "pkg", pkg)
    print("  result Packages count", len(result.get("Packages", [])))
    packages = [p for p in result.get("Packages", ()) if p.get("Identifier", {}).get("UID") == pkg.get("UID") or (item.get("PkgPath") and p.get("FilePath") == item.get("PkgPath"))]
    findings = [v for v in result.get("Vulnerabilities", ()) if v.get("VulnerabilityID") == item["VulnerabilityID"] and (v.get("PkgIdentifier", {}).get("UID") == pkg.get("UID") or (item.get("PkgPath") and v.get("PkgPath") == item.get("PkgPath")))]
    print("  packages matches", len(packages), "findings matches", len(findings))
    if packages:
        print("  package", {k: packages[0].get(k) for k in ("Name", "FilePath", "Version", "Release", "Identifier")})
    finding = json.loads(subjects[rel["subject"]["identity_id"]]["identity_key"]["canonical_form"])
    instance = json.loads(subjects[rel["object"]["identity_id"]]["identity_key"]["canonical_form"])
    print("  finding", finding)
    print("  instance", instance)
    component = instance.get("component", instance)
    print("  checks:",
          finding["vulnerability_id"] == item["VulnerabilityID"],
          finding["pkg_uid"] == pkg.get("UID"),
          instance.get("location") == item.get("PkgPath"),
          component.get("name") == item.get("PkgName"),
          component.get("purl") == pkg.get("PURl", pkg.get("PURL")),
          component.get("version") == item.get("InstalledVersion"),
          len(findings) == 1, (not result.get("Packages") or len(packages) == 1))
    if packages:
        p = packages[0]
        print("  pkg checks:", p.get("Name") == item["PkgName"], (p.get("Version") == item["InstalledVersion"] or (p.get("Release") and f"{p.get('Version')}-{p.get('Release')}" == item["InstalledVersion"])), p.get("Identifier") == pkg)

authority = TrivyFindingAuthority(path, digest)
view_result = resolve_result = None
from standalone_patch_assist.assembler.resolution import resolve_evidence
view = resolve_evidence(bundle, authority=authority)
print("authority direct:", [authority("relation", r, bundle) for r in bundle["fact_registry"]["relations"]])
print("resolve accepted:", [r["relation_id"] for r in view.relations("finding.affects")])
