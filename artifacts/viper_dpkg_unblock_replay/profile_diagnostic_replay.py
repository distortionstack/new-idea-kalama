import hashlib
import json
from pathlib import Path

from standalone_patch_assist.assembler.authority import (
    DebianPackageCompatibilityAuthority,
    DebianSecurityTrackerAuthority,
    PackageAvailabilityAuthority,
    TrivyFindingAuthority,
)
from standalone_patch_assist.profile_pipeline import compose_profiled_bundle, write_profiled_outputs
from standalone_patch_assist.composer import compose_patch_prompt
from standalone_patch_assist.config import PromptConfig
from standalone_patch_assist.assembler.resolution import resolve_evidence

ROOT = Path(__file__).resolve().parents[1]
BUNDLE_PATH = ROOT / "artifacts/fresh_replay_cve_2021_2163/collection/evidence_bundle.json"
REPORT_PATH = ROOT / "research/viper_ra_runs/default-20261217T190554Z/inputs/trivy_report.json"
OUTPUT = ROOT / "artifacts/fresh_replay_cve_2021_2163_diagnostic"
METADATA_URL = "https://snapshot.debian.org/file/51aae9ee9d65179e8660c9728be26d7f5bb9fc93/ee8ec71443d7b687cd244e784b4014b49b65a08ceb531466f530f7aa47ffe9ff"
ADVISORY_URL = "https://security-tracker.debian.org/tracker/CVE-2021-2163"

bundle = json.loads(BUNDLE_PATH.read_text())
raw_digest = hashlib.sha256(REPORT_PATH.read_bytes()).hexdigest()
authorities = (
    TrivyFindingAuthority(REPORT_PATH, raw_digest),
    PackageAvailabilityAuthority(allowed_hosts=("snapshot.debian.org",), allowed_urls=(METADATA_URL,)),
    DebianPackageCompatibilityAuthority(allowed_hosts=("snapshot.debian.org",), allowed_urls=(METADATA_URL,)),
    DebianSecurityTrackerAuthority(allowed_hosts=("security-tracker.debian.org",), allowed_urls=(ADVISORY_URL,)),
)

def authority(kind, record, current):
    return any(check(kind, record, current) is True for check in authorities)

controls = {
    "viper": {"fix_strategy": "PACKAGE_CHANGE"},
    "self_patch": {"fix_strategy": "TARGETED_OS_PACKAGE"},
    "fixing_outside_the_box": {"fix_strategy": "FOB-31"},
    "ponta": {"fix_strategy": "UPDATE_SUITABILITY"},
    "death_is_not_the_end": {"fix_strategy": "IMPLICIT_UPDATE"},
}
OUTPUT.mkdir(parents=True, exist_ok=True)
summary = {}
resolved = resolve_evidence(bundle, authority=authority)
summary["_resolver_with_authority"] = {
    predicate: len(resolved.relations(predicate))
    for predicate in ("finding.affects", "candidate.corrects", "candidate.compatible")
}
for profile, selected_controls in controls.items():
    out = OUTPUT / profile
    module = __import__("research_profiles.viper.decision" if profile == "viper" else f"research_profiles.{profile}.decision", fromlist=["decide"])
    decision = module.decide(bundle, selected_controls, authority=authority)
    files = {}
    prompt_generated = False
    prompt_ready = False
    prompt_error = None
    if decision.status == "SELECTED":
        try:
            prompt = compose_patch_prompt(bundle, PromptConfig(strategy=decision.execution_mechanism_id), {**selected_controls, "fix_strategy": decision.execution_mechanism_id})
            out.mkdir(parents=True, exist_ok=True)
            (out / "final_prompt.txt").write_text(f"MODE: {prompt.mode}\n\n{prompt.prompt}")
            (out / "readiness.json").write_text(json.dumps(prompt.readiness, indent=2, sort_keys=True))
            files = {"final_prompt.txt": str(out / "final_prompt.txt"), "readiness.json": str(out / "readiness.json")}
            prompt_generated = True
            prompt_ready = bool(prompt.readiness.get("ready"))
        except Exception as exc:
            prompt_error = str(exc)
    summary[profile] = {
        "controls": selected_controls,
        "status": decision.status,
        "reason": decision.reason,
        "strategy": decision.research_strategy_id,
        "mechanism": decision.execution_mechanism_id,
        "missing": list(decision.missing_requirements),
        "evidence_references": list(decision.evidence_references),
        "prompt_ready": prompt_ready,
        "prompt_generated": prompt_generated,
        "prompt_error": prompt_error,
        "files": files,
    }
(OUTPUT / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True))
print(json.dumps(summary, indent=2, sort_keys=True))
