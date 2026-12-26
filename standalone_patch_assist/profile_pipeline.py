"""Offline research-profile selection beside the caller-selected pipeline."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import hashlib
from importlib import import_module
import json
from pathlib import Path
from typing import Any, Mapping

from research_profiles.viper.decision import DecisionResult, decide

from .config import PROFILE_COMPOSITION_STRATEGY, validate_config
from .composer import PromptResult
from .pipeline import PipelineError, _canonical_hash, compose_validated_bundle, validate_evidence_bundle, write_generation_outputs
from .response_contracts import build_direct_response_contract, render_contract_instructions


_PROFILE_ROOT = Path(__file__).resolve().parents[1] / "research_profiles"
PROFILE_NAMES = ("viper", "self_patch", "fixing_outside_the_box")
_DIRECT_GENERATOR_NAMES = ("zero_shot_vulnerability_repair",)
_DECISION_STATES = {"SELECTED", "INSUFFICIENT_EVIDENCE", "CONFLICTING_EVIDENCE", "CONTROL_CONFLICT", "MULTIPLE_ALTERNATIVES", "UNSUPPORTED_MECHANISM", "NO_APPLICABLE_REMEDIATION", "RULES_PENDING"}


@dataclass(frozen=True)
class ProfileGenerationResult:
    decision: DecisionResult
    prompt_result: PromptResult | None
    manifest: dict[str, Any]
    controls: dict[str, Any]


def _decision_artifact(decision: DecisionResult) -> dict[str, Any]:
    payload = decision.to_dict()
    payload.pop("execution_mechanism_id", None)
    for alternative in payload["alternatives"]:
        alternative.pop("execution_mechanism_id", None)
    return payload


def compose_profiled_bundle(
    bundle: Mapping[str, Any],
    controls: Mapping[str, Any] | None = None,
    *,
    profile: str = "viper",
    config: Mapping[str, Any] | None = None,
    modules: Mapping[str, Any] | str | Path | None = None,
    authority=None,
) -> ProfileGenerationResult:
    """Select a route, then let the existing composer assess generation readiness."""
    if profile not in (*PROFILE_NAMES, *_DIRECT_GENERATOR_NAMES):
        raise PipelineError(f"unsupported research profile or direct generator: {profile}")
    profile_root = _PROFILE_ROOT / profile
    definitions = json.loads((profile_root / "definitions.json").read_text(encoding="utf-8"))
    generation_config = json.loads((profile_root / "generation.json").read_text(encoding="utf-8"))
    if modules is not None and profile != "zero_shot_vulnerability_repair":
        raise PipelineError("Profile generation uses research-strategy definitions, not mechanism-specific modules")
    expected_generation_version = "1" if profile == "zero_shot_vulnerability_repair" else "2"
    expected_generation_schema = "kalama.profile-generation-config/v1" if profile == "zero_shot_vulnerability_repair" else "kalama.profile-generation-config/v2"
    if (generation_config.get("profile_id") != profile or generation_config.get("version") != expected_generation_version
            or generation_config.get("schema") != expected_generation_schema):
        raise PipelineError("generation config identity does not match selected profile")
    if generation_config.get("generation_mode") == "DIRECT_PROFILE_GENERATION":
        if (profile != "zero_shot_vulnerability_repair" or generation_config.get("strategy") != "ZERO_SHOT_CODE_REPAIR"
                or generation_config.get("response_contract") != "VIPER_V4_DIRECT_RESPONSE"):
            raise PipelineError("invalid direct Profile generation configuration")
        validate_evidence_bundle(bundle)
        required = generation_config.get("readiness", {}).get("required")
        validation = generation_config.get("validation")
        if not isinstance(required, list) or not all(isinstance(item, list) and len(item) == 2 for item in required):
            raise PipelineError("invalid direct Profile readiness configuration")
        if not isinstance(validation, Mapping) or validation.get("contract_id") != "VIPER_V4_DIRECT_RESPONSE":
            raise PipelineError("invalid direct Profile response validation configuration")
        predicates = {item.get("predicate") for item in (*bundle.get("fact_registry", {}).get("facts", ()), *bundle.get("observations", ())) if isinstance(item, Mapping) and str(item.get("status", "OBSERVED")).upper() not in {"UNKNOWN", "CONFLICTING"}}
        missing = [label for predicate, label in required if predicate not in predicates]
        evidence_limit = generation_config.get("evidence_bundle_max_bytes")
        if type(evidence_limit) is not int or evidence_limit < 1:
            raise PipelineError("invalid direct Profile Evidence Bundle size limit")
        bundle_text = json.dumps(bundle, ensure_ascii=False, sort_keys=True)
        if len(bundle_text.encode("utf-8")) > evidence_limit:
            raise PipelineError("validated Evidence Bundle exceeds direct Profile size limit")
        decision = DecisionResult(profile, definitions["version"], generation_config["strategy"], None,
                                  "SELECTED", "Direct Profile strategy selected", (), tuple(missing), (), ())
        mode = "INFORMATION_REQUIRED" if missing else "PATCH_GENERATION"
        effective_controls = {"fix_strategy": generation_config["strategy"]}
        contract = build_direct_response_contract(generation_config["strategy"], "unknown", effective_controls, mode, validation_config=validation)
        references = bundle.get("evidence_references", ())
        known_refs = {item["evidence_reference_id"] for item in references if isinstance(item, Mapping) and item.get("evidence_reference_id")}
        candidate_records = [*bundle.get("fact_registry", {}).get("facts", ()), *bundle.get("observations", ())]
        verified_candidates = []
        for candidate in bundle.get("identities", {}).get("candidates", ()):
            linked = [record for record in candidate_records if isinstance(record, Mapping) and record.get("subject_ref") == candidate.get("candidate_id")]
            refs_for_candidate = sorted({ref for record in linked for ref in record.get("evidence_reference_ids", record.get("evidence_references", ())) if isinstance(ref, str) and ref in known_refs})
            if refs_for_candidate and linked and all(str(record.get("status", "UNKNOWN")).upper() == "OBSERVED" and isinstance(record.get("verification"), Mapping) and record["verification"] and all(value == "PASSED" for value in record["verification"].values()) for record in linked):
                verified_candidates.append({"candidate_id": candidate["candidate_id"], "identity_state": "VERIFIED", "provenance_refs": refs_for_candidate,
                                            "display_name": candidate.get("display_name"), "name": candidate.get("name"), "purl": candidate.get("purl"),
                                            "version": candidate.get("version"),
                                            "attributes": {key: candidate[key] for key in ("candidate_type", "display_name", "ecosystem", "namespace", "name", "version", "purl") if candidate.get(key) is not None}})
        contract["trusted_context"] = {
            "target": bundle.get("request", {}).get("target_reference", {}).get("requested_reference"),
            "cve": next((record.get("value", {}).get("value", record.get("value")) for record in (*bundle.get("fact_registry", {}).get("facts", ()), *bundle.get("observations", ())) if isinstance(record, Mapping) and record.get("predicate") == "vulnerability.id"), None),
            "components": sorted({str(item.get("value", {}).get("value", item.get("value"))) for item in (*bundle.get("fact_registry", {}).get("facts", ()), *bundle.get("observations", ())) if isinstance(item, Mapping) and item.get("predicate") == "component.name"}),
            "evidence_refs": sorted(known_refs),
            "candidates": verified_candidates,
        }
        template = (profile_root / generation_config["prompt_template"]).read_text(encoding="utf-8")
        contract_text = "\n".join((*render_contract_instructions(contract), "V4_JSON_SCHEMA: " + json.dumps(contract["response_schema"], ensure_ascii=False, sort_keys=True)))
        prompt = template.replace("{{EVIDENCE_BUNDLE}}", bundle_text).replace("{{RESPONSE_CONTRACT}}", contract_text)
        readiness = {"ready": not missing, "status": mode, "missing": missing, "generation_readiness": {"ready": not missing, "status": mode, "blocking": missing}}
        patch_input = {"bundle_id": bundle.get("bundle_id"), "collected_facts": {}, "evidence_references": deepcopy(list(references)),
                       "user_controls": {"remediation_controls": {"fix_strategy": generation_config["strategy"]}},
                       "prompt_configuration": {"output_requirements": {"response_schema": contract["response_schema"]}}}
        formatted = {"prompt_configuration": {"format": "JSON"}, "contract": contract, "contract_config": {"profile_id": profile, "research_strategy_id": generation_config["strategy"], "execution_mechanism_id": None, "response_contract": generation_config["response_contract"]}}
        prompt_result = PromptResult(patch_input, mode, readiness, prompt, formatted, generation_config["strategy"], module_manifest={"generation_config": generation_config, "response_contract": contract})
        manifest = {"profile_id": profile, "generation_mode": "DIRECT_PROFILE_GENERATION", "research_strategy": generation_config["strategy"],
                    "response_contract": contract, "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest()}
        return ProfileGenerationResult(decision, prompt_result, manifest, deepcopy(dict(controls or {})))
    selector = decide if profile == "viper" else import_module(f"research_profiles.{profile}.decision").decide
    validate_evidence_bundle(bundle)
    effective_controls = deepcopy(dict(controls or {}))
    bundle_hash = _canonical_hash(bundle)
    controls_hash = _canonical_hash(effective_controls)
    decision_bundle = deepcopy(dict(bundle))
    decision_controls = deepcopy(effective_controls)
    decision = selector(decision_bundle, decision_controls, authority=authority) if authority is not None else selector(decision_bundle, decision_controls)
    if (_canonical_hash(decision_bundle) != bundle_hash or _canonical_hash(decision_controls) != controls_hash
            or _canonical_hash(bundle) != bundle_hash or _canonical_hash(effective_controls) != controls_hash):
        raise PipelineError("research profile modified its inputs")
    known_refs = {item["evidence_reference_id"] for item in bundle["evidence_references"]}
    cited_refs = set(decision.evidence_references)
    cited_refs.update(ref for alternative in decision.alternatives for ref in alternative.evidence_references)
    if cited_refs - known_refs:
        raise PipelineError("research decision cites an unknown evidence reference")
    if (decision.profile_id, decision.profile_version) != (definitions["profile_id"], definitions["version"]):
        raise PipelineError("research decision identity does not match selected profile")
    if (generation_config.get("profile_id") != decision.profile_id or generation_config.get("version") != "2"
            or generation_config.get("schema") != "kalama.profile-generation-config/v2"):
        raise PipelineError("generation config identity does not match selected profile")
    if decision.status not in _DECISION_STATES:
        raise PipelineError("research decision has invalid status")
    if decision.status == "MULTIPLE_ALTERNATIVES" and len(decision.alternatives) < 2:
        raise PipelineError("research decision omitted applicable alternatives")
    prompt_result = None
    generation_readiness = None
    execution_controls = deepcopy(effective_controls)
    generation_status = "NOT_APPLICABLE"
    strategy_config = generation_config.get("strategies", {}).get(decision.research_strategy_id) if decision.research_strategy_id else None
    strategy_generation = strategy_config.get("generation") if isinstance(strategy_config, Mapping) else None
    proposal_only = (decision.status == "UNSUPPORTED_MECHANISM"
                     and isinstance(strategy_generation, Mapping)
                     and strategy_generation.get("proposal_only_when_execution_unsupported") is True)
    if decision.status == "SELECTED" or proposal_only:
        if not decision.research_strategy_id or not decision.applied_rule_ids or not decision.evidence_references:
            raise PipelineError("research decision route omitted a strategy, rule, or evidence")
        generation = strategy_config.get("generation") if isinstance(strategy_config, Mapping) else None
        prompt_definition = strategy_config.get("profile_strategy_prompt_definition") if isinstance(strategy_config, Mapping) else None
        if (not isinstance(generation, Mapping) or generation.get("implementation_status", generation.get("status")) not in {"IMPLEMENTATION_READY", "READY_FOR_COMPOSITION"}
                or not isinstance(prompt_definition, Mapping) or prompt_definition.get("implementation_status", prompt_definition.get("status")) not in {"IMPLEMENTATION_READY", "READY_FOR_COMPOSITION"}):
            generation_status = "BLOCKED_INCOMPLETE_STRATEGY_DEFINITION"
            generation_readiness = {"ready": False, "status": generation_status,
                                    "blocking": ["selected research strategy has no complete prompt definition"]}
        else:
            if (not isinstance(generation.get("validation"), Mapping)
                    or generation.get("response_contract") != generation["validation"].get("contract_id")):
                raise PipelineError("selected Profile strategy has unsupported response validation configuration")
            config_data = deepcopy(dict(config or {}))
            config_data.update(strategy=PROFILE_COMPOSITION_STRATEGY, profile_id=decision.profile_id,
                               research_strategy_id=decision.research_strategy_id, execution_mechanism_id=None)
            validated_config = validate_config(config_data)
            execution_controls.pop("fix_strategy", None)
            prompt_result = compose_validated_bundle(
                bundle, validated_config, execution_controls, modules=None,
                research_profile_module={"profile_id": decision.profile_id,
                                         "research_strategy_id": decision.research_strategy_id,
                                         "strategy_config": strategy_config,
                                         "decision_binding": {"reason": decision.reason,
                                                              "applied_rule_ids": list(decision.applied_rule_ids),
                                                              "evidence_references": list(decision.evidence_references)}},
                profile_id=decision.profile_id,
                research_strategy_id=decision.research_strategy_id,
            )
            if proposal_only:
                generation_status = "PROPOSAL_ONLY_COMPOSED" if prompt_result.readiness.get("ready") else "PROPOSAL_ONLY_INFORMATION_REQUIRED"
            else:
                generation_status = "COMPOSED" if prompt_result.readiness.get("ready") else "INFORMATION_REQUIRED"
    manifest = {
        "schema": "viper.research-decision-manifest/v1",
        "profile_id": decision.profile_id,
        "profile_version": decision.profile_version,
        "definitions_sha256": hashlib.sha256((profile_root / "definitions.json").read_bytes()).hexdigest(),
        "generation_config_sha256": hashlib.sha256((profile_root / "generation.json").read_bytes()).hexdigest(),
        "rules_sha256": hashlib.sha256((profile_root / "decision.py").read_bytes()).hexdigest(),
        "orchestrator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "composer_sha256": hashlib.sha256((Path(__file__).parent / "composer.py").read_bytes()).hexdigest(),
        "evidence_bundle_sha256": bundle_hash,
        "controls_sha256": controls_hash,
        "decision_result_sha256": _canonical_hash(decision.to_dict()),
        "prompt_sha256": hashlib.sha256(prompt_result.prompt.encode("utf-8")).hexdigest() if prompt_result else None,
        "final_prompt_file_sha256": hashlib.sha256(f"MODE: {prompt_result.mode}\n\n{prompt_result.prompt}".encode("utf-8")).hexdigest() if prompt_result else None,
        "generation_readiness": deepcopy(prompt_result.readiness) if prompt_result else generation_readiness,
        "generation_status": generation_status,
        "proposal_only": proposal_only,
        "research_strategy": decision.research_strategy_id,
        "research_controls": deepcopy(effective_controls),
        "execution_controls": deepcopy(execution_controls),
    }
    manifest["decision_result"] = _decision_artifact(decision)
    manifest["prompt_composition"] = "COMPOSED" if prompt_result else generation_status
    return ProfileGenerationResult(decision, prompt_result, manifest, deepcopy(effective_controls))


def write_profiled_outputs(output_dir: str | Path, bundle: Mapping[str, Any], result: ProfileGenerationResult) -> dict[str, str]:
    """Write new sidecars and ordinary generation artifacts only for a selected route."""
    directory = Path(output_dir)
    if directory.exists() and any(directory.iterdir()):
        raise PipelineError(f"profile output directory is not empty: {directory}")
    directory.mkdir(parents=True, exist_ok=True)
    paths = write_generation_outputs(directory, bundle, result.prompt_result) if result.prompt_result else {}
    if result.prompt_result is None:
        path = directory / "evidence_bundle.json"
        path.write_text(json.dumps(bundle, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        paths[path.name] = str(path)
    sidecars = {
        "controls.json": result.controls,
        "decision_result.json": _decision_artifact(result.decision),
        "decision_manifest.json": result.manifest,
    }
    for name, value in sidecars.items():
        path = directory / name
        path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        paths[name] = str(path)
    return paths


__all__ = ["ProfileGenerationResult", "compose_profiled_bundle", "write_profiled_outputs"]
