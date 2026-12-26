"""Versioned, proposal-only response contracts for generated remediation scripts.

This contract is owned by standalone_patch_assist.  It intentionally does not
change Evidence Collector contracts: the Collector supplies facts, while this
module constrains the LLM response that consumes those facts.
"""

from __future__ import annotations

import ast
from copy import deepcopy
from dataclasses import dataclass
import json
import re
import shlex
import subprocess
from typing import Any, Mapping, Iterable

from jsonschema import Draft202012Validator
from .strategy_config import STRATEGIES, ECOSYSTEM_CONTEXTS, UNIVERSAL_VALIDATION_CONFIG


RESPONSE_CONTRACT_VERSION = "standalone.patch-response/v2"
SUPPORTED_INTERPRETERS = ("POSIX_SH", "BASH", "PYTHON")
SUPPORTED_ENTRYPOINTS = {
    "POSIX_SH": ("/bin/sh", "sh"),
    "BASH": ("/bin/bash", "bash"),
    "PYTHON": ("/usr/bin/python3", "python3"),
}

_ECOSYSTEM_ALIASES = {
    "deb": "debian",
    "dpkg": "debian",
    "ubuntu": "debian",
    "apk": "alpine",
    "rpm": "redhat",
    "rhel": "redhat",
    "centos": "redhat",
}

STRATEGY_PROFILES: dict[str, dict[str, Any]] = {key: value["profile"] for key, value in STRATEGIES.items()}
_STRATEGY_STEPS = {key: [tuple(item) for item in value["steps"]] for key, value in STRATEGIES.items()}
_DIRECT_STEPS = {key: tuple(value["direct_steps"]) for key, value in STRATEGIES.items()}
ECOSYSTEM_PROFILES: dict[str, dict[str, Any]] = {key: {"allowed_contexts": value} for key, value in ECOSYSTEM_CONTEXTS.items()}

def normalize_ecosystem(value: Any) -> str:
    """Return a comparison alias without changing the original evidence."""

    raw = str(value or "unknown").strip().casefold()
    return _ECOSYSTEM_ALIASES.get(raw, raw or "unknown")


def _control_value(value: Any) -> tuple[str, str]:
    if isinstance(value, Mapping):
        return str(value.get("value", "UNSPECIFIED")), str(value.get("status", "UNSET"))
    raw = str(value or "UNSPECIFIED")
    return raw, "SET" if raw not in {"UNSPECIFIED", "UNKNOWN", ""} else "UNSET"


def _effective_control_decision(controls: Mapping[str, Any], strategy: str | None = None, required_controls: Iterable[str] | None = None, strategy_profile: Mapping[str, Any] | None = None) -> dict[str, Any]:
    configured = required_controls if required_controls is not None else STRATEGIES.get(strategy, {}).get("required_controls", ("component_origin", "fix_source", "fix_selection_policy"))
    required = tuple(dict.fromkeys(("fix_strategy", *configured)))
    values: dict[str, dict[str, str]] = {}
    missing: list[str] = []
    for name in required:
        value, status = _control_value(controls.get(name))
        values[name] = {"value": value, "status": status}
        if status != "SET" or value in {"UNSPECIFIED", "UNKNOWN", ""}:
            missing.append(name)
    strategy = values["fix_strategy"]["value"]
    profile = strategy_profile if strategy_profile is not None else STRATEGY_PROFILES.get(strategy, {})
    incompatible: list[str] = []
    origin = values.get("component_origin", {}).get("value")
    source = values.get("fix_source", {}).get("value")
    if "component_origin" in required and profile.get("allowed_component_origins") and origin not in profile["allowed_component_origins"]:
        incompatible.append(f"component_origin={origin}")
    if "fix_source" in required and profile.get("allowed_sources") and source not in profile["allowed_sources"]:
        incompatible.append(f"fix_source={source}")
    missing.extend(incompatible)
    return {
        "required": list(required),
        "values": values,
        "executable_response_allowed": not missing,
        "missing": missing,
        "incompatible": incompatible,
        "rule": "all four user-authoritative controls must be SET for an executable response",
    }


def _candidate_schema(strategy: str | None = None) -> dict[str, Any]:
    candidate_type = {"PACKAGE_CHANGE": "PACKAGE", "DEPENDENCY_CHANGE": "DEPENDENCY", "ARTIFACT_REPLACEMENT": "ARTIFACT", "BASE_IMAGE_CHANGE": "BASE_IMAGE"}.get(strategy)
    return {
        "type": "object",
        "required": ["candidate_id", "candidate_type", "identity", "version", "source", "verification_status"],
        "properties": {
            "candidate_id": {"type": "string", "minLength": 1},
            "candidate_type": {"const": candidate_type} if candidate_type else {"type": "string", "minLength": 1},
            "identity": {"type": "object", "minProperties": 1},
            "version": {"type": "string", "minLength": 1},
            "source": {
                "type": "object",
                "required": ["kind", "reference"],
                "properties": {
                    "kind": {"type": "string", "minLength": 1},
                    "reference": {"type": "string", "minLength": 1},
                },
                "additionalProperties": False,
            },
            "location": {"type": ["string", "array"]},
            "digest": {"type": "string", "pattern": "^[A-Fa-f0-9]{64}$"},
            "compatibility": {"type": "object"},
            "verification_status": {"type": "string", "enum": ["VERIFIED", "PARTIAL", "UNKNOWN", "CONFLICTING"]},
        },
        "additionalProperties": False,
    }


def _old_command_properties(strategy: str) -> dict[str, Any]:
    return {
        "remediation_summary": {"type": "string", "minLength": 1},
        "selected_or_recommended_candidate": _candidate_schema(strategy),
        "candidate_selection_rationale": {"type": "string", "minLength": 1},
        "evidence_references": {"type": "array", "items": {"type": "string", "minLength": 1}, "minItems": 1},
        "preconditions": {"type": "array", "items": {"type": "string"}, "minItems": 1},
        "remediation_script": {"type": "string", "minLength": 1, "pattern": "\\S"},
        "script_language": {"type": "string", "enum": list(SUPPORTED_INTERPRETERS)},
        "ordered_patch_commands": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["order", "phase", "command", "purpose", "execution_context", "expected_changes"],
                "properties": {
                    "order": {"type": "integer", "minimum": 1},
                    "phase": {"type": "string", "enum": ["PREFLIGHT", "MUTATION", "VALIDATION", "ROLLBACK"]},
                    "command": {"type": "string", "minLength": 1},
                    "purpose": {"type": "string", "minLength": 1},
                    "execution_context": {"type": "string", "minLength": 1},
                    "expected_changes": {"type": "string", "minLength": 1},
                },
                "additionalProperties": False,
            },
        },
        "expected_changes": {"type": "array", "items": {"type": "string"}, "minItems": 1},
        "compatibility_risks": {"type": "array", "items": {"type": "string"}},
        "validation_commands": {"type": "array", "items": {"type": "string"}, "minItems": 1},
        "rollback_or_recovery": {"type": "array", "items": {"type": "string"}, "minItems": 1},
        "unresolved_limitations": {"type": "array", "items": {"type": "string"}},
    }


def _command_schema(strategy: str, ecosystem: str, controls: Mapping[str, Any]) -> dict[str, Any]:
    strategy_profile = STRATEGY_PROFILES[strategy]
    contexts = list(strategy_profile["allowed_contexts"])
    ecosystem_profile = ECOSYSTEM_PROFILES.get(ecosystem, ECOSYSTEM_PROFILES["unknown"])
    if ecosystem_profile["allowed_contexts"] and strategy != "UNIVERSAL_STRATEGY":
        contexts = [item for item in contexts if item in ecosystem_profile["allowed_contexts"]]
    decision = _effective_control_decision(controls, strategy)
    properties = _old_command_properties(strategy)
    properties.update({
        "response_state": {"type": "string", "enum": ["PATCH_GENERATION", "CONDITIONAL_PATCH_GENERATION"]},
        "response_structure": {
            "type": "object",
            "required": ["response_state", "objective", "strategy", "human_review_required", "executable"],
            "properties": {
                "response_state": {"type": "string", "enum": ["PATCH_GENERATION", "CONDITIONAL_PATCH_GENERATION"]},
                "objective": {"const": "PATCH_COMMAND_GENERATION"},
                "strategy": {"const": strategy},
                "human_review_required": {"const": True},
                "executable": {"const": True},
            },
            "additionalProperties": False,
        },
        "remediation_plan": {
            "type": "object",
            "required": ["strategy", "target_scope", "candidate", "changes", "rationale"],
            "properties": {
                "strategy": {"const": strategy},
                "target_scope": {"type": "string", "minLength": 1},
            "candidate": _candidate_schema(strategy),
                "changes": {"type": "array", "items": {"type": "string", "minLength": 1}, "minItems": 1},
                "rationale": {"type": "string", "minLength": 1},
            },
            "additionalProperties": False,
        },
        "execution_plan": {
            "type": "object",
            "required": ["interpreter", "entrypoint", "execution_context", "preflight_required", "preflight_checks", "mutation_allowed_after"],
            "properties": {
                "interpreter": {"type": "string", "enum": strategy_profile["allowed_interpreters"]},
                "entrypoint": {"type": "string", "enum": [entry for name in strategy_profile["allowed_interpreters"] for entry in SUPPORTED_ENTRYPOINTS[name]]},
                "execution_context": {"type": "string", "enum": contexts},
                "preflight_required": {"type": "boolean"},
                "preflight_checks": {"type": "array", "items": {"type": "string"}},
                "mutation_allowed_after": {"type": "integer", "minimum": 1},
            },
            "additionalProperties": False,
        },
        "evidence_and_assessment": {
            "type": "object",
            "required": ["evidence_references", "target_context", "vulnerability_context", "affected_components", "assessment", "uncertainties"],
            "properties": {
                "evidence_references": {"type": "array", "items": {"type": "string", "minLength": 1}, "minItems": 1},
                "target_context": {"type": "object", "minProperties": 1},
                "vulnerability_context": {"type": "object", "minProperties": 1},
                "affected_components": {"type": "array", "items": {"type": "string", "minLength": 1}, "minItems": 1},
                "assessment": {"type": "string", "minLength": 1},
                "uncertainties": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
        "verification_plan": {
            "type": "object",
            "required": ["pre_change_checks", "post_change_checks", "expected_changes", "rollback_or_recovery"],
            "properties": {
                "pre_change_checks": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "post_change_checks": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "expected_changes": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "rollback_or_recovery": {"type": "array", "items": {"type": "string"}, "minItems": 1},
            },
            "additionalProperties": False,
        },
    })
    required = list(properties)
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": RESPONSE_CONTRACT_VERSION,
        "title": "Standalone Patch Response v2",
        "type": "object",
        "required": required,
        "properties": properties,
        "additionalProperties": False,
        "x-contract": {
            "version": RESPONSE_CONTRACT_VERSION,
            "strategy": strategy,
            "ecosystem": ecosystem,
            "effective_controls": decision,
            "allowed_interpreters": strategy_profile["allowed_interpreters"],
            "allowed_execution_contexts": contexts,
        },
    }


def _information_schema() -> dict[str, Any]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": RESPONSE_CONTRACT_VERSION,
        "title": "Standalone Patch Information Required Response v2",
        "type": "object",
        "required": ["response_state", "missing_information", "evidence_and_assessment", "verification_plan", "unresolved_limitations"],
        "properties": {
            "response_state": {"enum": ["INFORMATION_REQUIRED", "NO_APPLICABLE_FIX"]},
            "missing_information": {"type": "array", "items": {"type": "object", "required": ["field", "classification", "reason"], "properties": {"field": {"type": "string", "minLength": 1}, "classification": {"type": "string", "enum": ["CRITICAL", "DISCOVERABLE_PREFLIGHT", "SUPPORTING"]}, "reason": {"type": "string", "minLength": 1}, "suggested_source": {"type": "string"}}, "additionalProperties": False}},
            "evidence_and_assessment": {"type": "object", "required": ["evidence_references", "assessment", "uncertainties"], "properties": {"evidence_references": {"type": "array", "items": {"type": "string"}}, "assessment": {"type": "string", "minLength": 1}, "uncertainties": {"type": "array", "items": {"type": "string"}}}, "additionalProperties": False},
            "verification_plan": {"type": "object", "required": ["status", "validation_steps"], "properties": {"status": {"const": "NOT_EXECUTABLE"}, "validation_steps": {"type": "array", "items": {"type": "string"}}}, "additionalProperties": False},
            "unresolved_limitations": {"type": "array", "items": {"type": "string"}},
            "reason": {"type": "string"},
        },
        "allOf": [{"if": {"properties": {"response_state": {"const": "INFORMATION_REQUIRED"}}}, "then": {"properties": {"missing_information": {"minItems": 1}}}, "else": {"required": ["reason"], "properties": {"reason": {"type": "string", "pattern": "\\S"}}}}],
        "additionalProperties": False,
    }


def build_response_contract(strategy: str, ecosystem: Any, controls: Mapping[str, Any], mode: str, *, validation_config: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Build the final versioned schema and its decision metadata."""

    strategy = str(strategy).upper()
    if strategy not in STRATEGY_PROFILES:
        raise ValueError(f"unsupported strategy: {strategy}")
    normalized = normalize_ecosystem(ecosystem)
    info = _information_schema()
    if mode == "INFORMATION_REQUIRED":
        schema = info
    else:
        command = _command_schema(strategy, normalized, controls)
        schema = {"$schema": command["$schema"], "$id": RESPONSE_CONTRACT_VERSION,
                  "oneOf": [{k: v for k, v in command.items() if k not in {"$schema", "$id"}},
                            {k: v for k, v in info.items() if k not in {"$schema", "$id"}}]}
    profile = validation_config or STRATEGY_PROFILES[strategy]
    required_controls = validation_config.get("required_controls") if validation_config else None
    decision = _effective_control_decision(controls, strategy, required_controls, profile)
    schema["x-contract"] = {
        **dict(schema.get("x-contract", {})),
        "mode": mode,
        "strategy": strategy,
        "ecosystem": normalized,
        "effective_controls": decision,
    }
    return {
        "version": RESPONSE_CONTRACT_VERSION,
        "mode": mode,
        "strategy": strategy,
        "ecosystem": normalized,
        "effective_controls": decision,
        "strategy_profile": deepcopy(profile),
        "ecosystem_profile": deepcopy(ECOSYSTEM_PROFILES.get(normalized, ECOSYSTEM_PROFILES["unknown"])),
        "response_schema": schema,
    }


def render_contract_instructions(contract: Mapping[str, Any]) -> tuple[str, ...]:
    """Render all five response contracts into LLM-facing instructions."""

    mode = str(contract.get("mode"))
    strategy = str(contract.get("strategy"))
    profile = contract.get("strategy_profile", {})
    ecosystem_profile = contract.get("ecosystem_profile", {})
    controls = contract.get("effective_controls", {})
    validation_config = contract.get("validation_config", {})
    steps = validation_config.get("remediation_step_recognizers", {}).get("phased", ()) if validation_config else _STRATEGY_STEPS.get(strategy, ())
    required_controls = controls.get("required", ("fix_strategy", "component_origin", "fix_source", "fix_selection_policy"))
    step_instruction = (
        "SUPPORTED_STEP_CHECKS: ordered commands must include these phase and command patterns: " + "; ".join(phase + " " + pattern for phase, pattern in steps) + (". Unsupported operations require manual review." if validation_config and not steps else ". These checks do not establish execution safety.")
        if validation_config else
        "SUPPORTED_STEP_CHECKS: ordered commands must include these phase and command patterns: " + "; ".join(phase + " " + pattern for phase, pattern in steps) + ". Package and artifact mutation commands, or dependency validation commands, must name an affected component. These checks do not establish execution safety."
    )
    control_instruction = (
        "EFFECTIVE_CONTROL_RULE: " + ", ".join(required_controls) + " must be SET for an executable response; otherwise use INFORMATION_REQUIRED."
        if validation_config else
        "EFFECTIVE_CONTROL_RULE: all four user-authoritative controls must be SET for an executable response; otherwise use INFORMATION_REQUIRED while preserving non-critical uncertainty."
    )
    executable = bool(controls.get("executable_response_allowed")) and mode != "INFORMATION_REQUIRED"
    candidate_bound = not validation_config or validation_config.get("response_requirements", {}).get("candidate_binding", True)
    if executable:
        response_state = "PATCH_GENERATION, CONDITIONAL_PATCH_GENERATION, INFORMATION_REQUIRED or NO_APPLICABLE_FIX"
        script_line = "For executable states return a non-empty remediation_script and follow the interpreter, entrypoint, execution context, candidate and evidence rules. If no justified script exists, return INFORMATION_REQUIRED or NO_APPLICABLE_FIX without a script or candidate."
        remediation_line = ("REMEDIATION_PLAN: put the exact target image reference in target_scope, distinguish installed occurrence from remediation candidate, bind the candidate to its source/location/digest/compatibility and explain the selection rationale."
                            if candidate_bound else
                            "REMEDIATION_PLAN: bind the proposed operations to the exact target, CVE and affected components. Include candidate identity only when supplied evidence binds one; otherwise preserve the uncertainty and request the missing evidence.")
        execution_line = "EXECUTION_PLAN: identify interpreter, entrypoint, execution context, ordered phases and mutation boundary. For conditional shell scripts, start with each declared preflight as `if ! test ...; then exit 1; fi`; only literal test arguments are supported. Conditional Python scripts require manual review."
        verification_line = "VERIFICATION_PLAN: include pre-change checks, post-change validation, expected changes and rollback/recovery. A CONDITIONAL_PATCH_GENERATION response must complete preflight checks before any MUTATION phase."
    else:
        response_state = "INFORMATION_REQUIRED"
        script_line = "Return a non-executable information response; do not fabricate a candidate or a complete script."
        remediation_line = "REMEDIATION_PLAN: do not select or invent a remediation candidate; identify which candidate, target, or compatibility fact is missing and request it with its source."
        execution_line = "EXECUTION_PLAN: no executable plan or mutation is required in this state; report only discoverable preflight checks and keep execution authority with the human."
        verification_line = "VERIFICATION_PLAN: do not claim validation or mutation; list the evidence checks needed before a later executable response can be considered."
    return (
        f"RESPONSE_CONTRACT_VERSION: {RESPONSE_CONTRACT_VERSION}.",
        f"RESPONSE_STRUCTURE: response_state={response_state}; strategy={strategy}; human review is required for executable proposals. {script_line}",
        remediation_line,
        execution_line,
        "STRATEGY_PROFILE: required evidence=" + ", ".join(str(item) for item in profile.get("required_evidence", ())) + "; mutation requirements=" + ", ".join(str(item) for item in profile.get("mutation_requirements", ())) + ".",
        step_instruction,
        "ECOSYSTEM_PROFILE: ecosystem=" + str(contract.get("ecosystem", "unknown")) + "; allowed execution contexts=" + ", ".join(str(item) for item in ecosystem_profile.get("allowed_contexts", ())) + ".",
        ("EVIDENCE_AND_ASSESSMENT: for executable responses put the exact target reference in target_context.target, CVE in vulnerability_context.id, and affected component names in affected_components. Cite supplied evidence, retain provenance and conflicts, and separate observations from assessment."
         if candidate_bound else
         "EVIDENCE_AND_ASSESSMENT: bind target, CVE and affected components to supplied evidence references. Preserve provenance and conflicts, and do not infer candidate identity or availability."),
        verification_line,
        control_instruction,
        "STATIC_POLICY: the response is a proposal only. Syntax and policy are validated without executing the script; never claim that a command ran.",
    )


def compact_response_schema(contract: Mapping[str, Any]) -> dict[str, Any]:
    """Return the LLM-facing schema summary; the full schema remains exported.

    The full JSON Schema is deliberately kept in PATCH_PROMPT_INPUT and the
    sidecar response_schema.json.  Repeating every nested schema in the prompt
    would crowd out decision-relevant evidence; the five contract instructions
    and this required-field summary are the authoritative rendering contract.
    """

    schema = contract.get("response_schema", {})
    result: dict[str, Any] = {
        "$id": schema.get("$id", RESPONSE_CONTRACT_VERSION),
        "type": "object",
        "required": list(schema.get("required", ())),
    }
    if contract.get("mode") == "INFORMATION_REQUIRED":
        result["response_state"] = "INFORMATION_REQUIRED"
        result["non_executable"] = True
    else:
        profile = contract.get("strategy_profile", {})
        execution = schema.get("properties", {}).get("execution_plan", {})
        result.update({
            "response_states": ["PATCH_GENERATION", "CONDITIONAL_PATCH_GENERATION"],
            "allowed_interpreters": list(profile.get("allowed_interpreters", ())),
            "allowed_execution_contexts": list(execution.get("properties", {}).get("execution_context", {}).get("enum", ())),
            "candidate_required_fields": ["candidate_id", "candidate_type", "identity", "version", "source", "verification_status"],
            "conditional_preflight_before_mutation": True,
            "non_empty_script": True,
        })
    return result


_DANGEROUS_SCRIPT_PATTERNS = (
    re.compile(r"\b(eval|exec)\s*\("),
    re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(sh|bash)\b", re.I),
    re.compile(r"\bdocker\s+run\b[^\n]*--privileged\b", re.I),
    re.compile(r"\b(nsenter|mount)\b", re.I),
    re.compile(r"\b(?:mkfs|fdisk|parted|wipefs|shutdown|reboot)\b", re.I),
    re.compile(r"\brm\s+(?:-[A-Za-z]+\s+)*(?:/(?:home|boot|root)(?:/|\b)|/\s*(?:$|[;&|]))", re.I),
    re.compile(r"\b(?:docker|podman)\s+(?:exec|run)\b", re.I),
)


def static_validate_script(language: str, script: str) -> list[str]:
    """Perform parse/policy checks only; this function never executes a script."""

    errors: list[str] = []
    if not isinstance(script, str) or not script.strip():
        return ["remediation_script must be non-empty"]
    if language not in SUPPORTED_INTERPRETERS:
        return [f"unsupported script interpreter: {language}"]
    for pattern in _DANGEROUS_SCRIPT_PATTERNS:
        if pattern.search(script):
            errors.append(f"script violates static policy: {pattern.pattern}")
    if language in {"POSIX_SH", "BASH"}:
        try:
            parsed = subprocess.run(["/bin/sh" if language == "POSIX_SH" else "/bin/bash", "-n"], input=script, text=True, capture_output=True, timeout=5)
            if parsed.returncode:
                errors.append(f"shell syntax: {parsed.stderr.strip()}")
        except (OSError, subprocess.SubprocessError):
            errors.append("shell syntax checker unavailable")
        for index, line in enumerate(script.splitlines(), 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            try:
                shlex.split(line, comments=True, posix=True)
            except ValueError as exc:
                errors.append(f"shell syntax line {index}: {exc}")
    elif language == "PYTHON":
        try:
            ast.parse(script, mode="exec")
        except SyntaxError as exc:
            errors.append(f"python syntax line {exc.lineno}: {exc.msg}")
    return errors


def _response_evidence_refs(response: Mapping[str, Any]) -> set[str]:
    refs: set[str] = set()
    for key in ("evidence_references",):
        value = response.get(key, ())
        if isinstance(value, Iterable) and not isinstance(value, (str, bytes, Mapping)):
            refs.update(str(item) for item in value)
    for parent in ("evidence_and_assessment",):
        value = response.get(parent, {})
        if isinstance(value, Mapping):
            nested = value.get("evidence_references", ())
            if isinstance(nested, Iterable) and not isinstance(nested, (str, bytes, Mapping)):
                refs.update(str(item) for item in nested)
    return refs


@dataclass(frozen=True)
class ContractValidationResult:
    valid: bool
    errors: tuple[str, ...]
    schema_errors: tuple[str, ...] = ()
    policy_errors: tuple[str, ...] = ()
    policy_assessment: str = "UNVERIFIABLE"

    def to_dict(self) -> dict[str, Any]:
        return {"valid": self.valid, "errors": list(self.errors), "schema_errors": list(self.schema_errors), "policy_errors": list(self.policy_errors), "policy_assessment": self.policy_assessment}


def validate_response(
    response: Mapping[str, Any],
    contract: Mapping[str, Any],
    *,
    available_evidence_refs: Iterable[str] | None = None,
) -> ContractValidationResult:
    """Validate schema, candidate binding, controls, evidence refs and static policy."""

    if not isinstance(response, Mapping):
        return ContractValidationResult(False, ("response must be an object",), policy_assessment="VIOLATED")
    if contract.get("version") in {COMPACT_RESPONSE_VERSION, DIRECT_RESPONSE_VERSION}:
        return _validate_compact_response(response, contract, available_evidence_refs)
    schema = contract.get("response_schema")
    if not isinstance(schema, Mapping):
        return ContractValidationResult(False, ("contract.response_schema is missing",))
    schema_errors = tuple(
        f"{list(error.path)}: {error.message}"
        for error in sorted(Draft202012Validator(schema).iter_errors(response), key=lambda item: list(item.path))
    )
    if schema_errors:
        return ContractValidationResult(False, schema_errors, schema_errors, (), "VIOLATED")
    policy_errors: list[str] = []
    mode = str(contract.get("mode"))
    strategy = str(contract.get("strategy"))
    if response.get("response_state") in {"INFORMATION_REQUIRED", "NO_APPLICABLE_FIX"}:
        pass
    else:
        decision = contract.get("effective_controls", {})
        trusted = contract.get("trusted_context", {})
        assessment_data = response["evidence_and_assessment"]
        if trusted.get("target") and assessment_data["target_context"].get("target") != trusted["target"]:
            policy_errors.append("response target does not match generation input")
        if trusted.get("target") and response["remediation_plan"]["target_scope"] != trusted["target"]:
            policy_errors.append("remediation target does not match generation input")
        if trusted.get("cve") and assessment_data["vulnerability_context"].get("id") != trusted["cve"]:
            policy_errors.append("response CVE does not match generation input")
        if trusted.get("components") and not set(assessment_data["affected_components"]).issubset(set(trusted["components"])):
            policy_errors.append("response names an unrelated affected component")
        if response["response_structure"]["response_state"] != response["response_state"]:
            policy_errors.append("response state differs from response_structure")
        if not decision.get("executable_response_allowed"):
            policy_errors.append("executable response is not allowed while effective controls are unresolved")
        candidate = response.get("selected_or_recommended_candidate")
        if not isinstance(candidate, Mapping) or not candidate.get("candidate_id"):
            policy_errors.append("executable response requires a bound candidate structure")
        elif ((decision.get("values", {}).get("fix_source", {}).get("status") == "SET"
               and candidate.get("source", {}).get("kind") != decision.get("values", {}).get("fix_source", {}).get("value"))
              or candidate != response["remediation_plan"]["candidate"]):
            policy_errors.append("candidate source or remediation plan conflicts with effective controls")
        expected_candidate_type = {
            "PACKAGE_CHANGE": "PACKAGE", "DEPENDENCY_CHANGE": "DEPENDENCY",
            "ARTIFACT_REPLACEMENT": "ARTIFACT", "BASE_IMAGE_CHANGE": "BASE_IMAGE",
        }.get(strategy)
        if expected_candidate_type and isinstance(candidate, Mapping) and candidate.get("candidate_type") != expected_candidate_type:
            policy_errors.append("candidate type conflicts with remediation strategy")
        plan = response.get("execution_plan", {})
        language = response.get("script_language")
        if plan.get("interpreter") != language:
            policy_errors.append("execution plan interpreter differs from script language")
        if language not in contract.get("strategy_profile", {}).get("allowed_interpreters", ()):
            policy_errors.append(f"interpreter {language!r} is not allowed for {strategy}")
        entrypoint = plan.get("entrypoint") if isinstance(plan, Mapping) else None
        if language in SUPPORTED_ENTRYPOINTS and entrypoint not in SUPPORTED_ENTRYPOINTS[language]:
            policy_errors.append(f"unsupported entrypoint {entrypoint!r} for {language}")
        allowed_contexts = contract.get("x-contract", {}).get("allowed_execution_contexts", contract.get("strategy_profile", {}).get("allowed_contexts", ()))
        context = plan.get("execution_context") if isinstance(plan, Mapping) else None
        if context not in allowed_contexts:
            policy_errors.append(f"unsupported execution context {context!r}")
        policy_errors.extend(static_validate_script(str(language), str(response.get("remediation_script", ""))))
        commands = response.get("ordered_patch_commands", ())
        if isinstance(commands, list):
            if strategy != "BASE_IMAGE_CHANGE":
                relevant_phase = "VALIDATION" if strategy == "DEPENDENCY_CHANGE" else "MUTATION"
                relevant = [item["command"] for item in commands if item["phase"] == relevant_phase]
                if not any(name in command for name in assessment_data["affected_components"] for command in relevant):
                    policy_errors.append("remediation commands do not identify an affected component")
            for phase, pattern in _STRATEGY_STEPS.get(strategy, ()):
                if not any(item["phase"] == phase and re.search(pattern, item["command"], re.I) for item in commands):
                    policy_errors.append(f"missing supported {strategy} {phase.lower()} step: {pattern}")
            phases = {item["phase"] for item in commands}
            if not {"MUTATION", "VALIDATION"}.issubset(phases):
                policy_errors.append("remediation requires mutation and validation phases")
            for item in commands:
                if item["execution_context"] != context:
                    policy_errors.append("command execution context differs from execution plan")
                if item["phase"] in {"PREFLIGHT", "MUTATION", "VALIDATION"} and item["command"] not in response["remediation_script"]:
                    policy_errors.append("script does not contain a declared remediation or validation command")
            for item in commands:
                for pattern in _DANGEROUS_SCRIPT_PATTERNS:
                    if pattern.search(item.get("command", "")):
                        policy_errors.append("supporting command violates static policy")
            orders = [item.get("order") for item in commands if isinstance(item, Mapping)]
            if len(orders) != len(set(orders)) or orders != sorted(orders):
                policy_errors.append("ordered_patch_commands must have unique ascending order values")
            if response.get("response_state") == "CONDITIONAL_PATCH_GENERATION":
                if not plan.get("preflight_required") or not plan.get("preflight_checks"):
                    policy_errors.append("conditional response requires preflight_required and preflight_checks")
                mutation_orders = [item.get("order") for item in commands if isinstance(item, Mapping) and item.get("phase") == "MUTATION"]
                preflight_orders = [item.get("order") for item in commands if isinstance(item, Mapping) and item.get("phase") == "PREFLIGHT"]
                if not mutation_orders or not preflight_orders or max(preflight_orders) >= min(mutation_orders):
                    policy_errors.append("conditional response must place all PREFLIGHT commands before MUTATION")
                if mutation_orders and plan.get("mutation_allowed_after", 0) >= min(mutation_orders):
                    policy_errors.append("mutation boundary must precede the first mutation command")
                checks = plan.get("preflight_checks", [])
                declared = [item["command"] for item in commands if item.get("phase") == "PREFLIGHT"]
                lines = [line.strip() for line in response["remediation_script"].splitlines() if line.strip() and not line.lstrip().startswith("#")]
                if (language not in {"POSIX_SH", "BASH"} or checks != declared or not checks
                    or any(not re.fullmatch(r"test(?: [A-Za-z0-9_./=:+,@%-]+)+", check) for check in checks)
                    or lines[:len(checks)] != [f"if ! {check}; then exit 1; fi" for check in checks]):
                    policy_errors.append("unsupported conditional preflight control flow; manual review required")
        for command in response.get("validation_commands", ()):
            if any(pattern.search(command) for pattern in _DANGEROUS_SCRIPT_PATTERNS):
                policy_errors.append("validation command violates static policy")
    if available_evidence_refs is not None:
        allowed = {str(item) for item in available_evidence_refs}
        invalid = sorted(_response_evidence_refs(response) - allowed)
        policy_errors.extend(f"invalid evidence reference: {item}" for item in invalid)
    errors = tuple(schema_errors + tuple(policy_errors))
    assessment = "VIOLATED" if errors else "CONSISTENT"
    return ContractValidationResult(not errors, errors, schema_errors, tuple(policy_errors), assessment)


__all__ = [
    "ECOSYSTEM_PROFILES",
    "RESPONSE_CONTRACT_VERSION",
    "STRATEGY_PROFILES",
    "ContractValidationResult",
    "build_response_contract",
    "compact_response_schema",
    "normalize_ecosystem",
    "render_contract_instructions",
    "static_validate_script",
    "validate_response",
]

COMPACT_RESPONSE_VERSION = "standalone.patch-response/v3"
DIRECT_RESPONSE_VERSION = "standalone.patch-response/v4"


_CONTEXTS = frozenset(context for profile in STRATEGY_PROFILES.values() for context in profile["allowed_contexts"])


def _validation_profile(config: Mapping[str, Any], strategy: str) -> dict[str, Any]:
    expected = {"contract_id", "allowed_interpreters", "allowed_execution_contexts", "candidate_constraints",
        "required_controls", "required_evidence", "remediation_step_recognizers", "response_requirements"}
    expected_contract = "UNIVERSAL_DIRECT_RESPONSE" if strategy == "UNIVERSAL_STRATEGY" else "VIPER_V4_DIRECT_RESPONSE"
    if set(config) != expected or config.get("contract_id") != expected_contract:
        raise ValueError("invalid Profile response validation configuration")
    interpreters = config["allowed_interpreters"]
    contexts = config["allowed_execution_contexts"]
    required_controls = config["required_controls"]
    required_evidence = config["required_evidence"]
    candidate = config["candidate_constraints"]
    requirements = config["response_requirements"]
    recognizers = config["remediation_step_recognizers"]
    if (not isinstance(interpreters, list) or not interpreters or any(item not in SUPPORTED_INTERPRETERS for item in interpreters)
            or not isinstance(contexts, list) or not contexts or any(item not in _CONTEXTS for item in contexts)):
        raise ValueError("invalid Profile interpreter or execution context configuration")
    if (not isinstance(required_controls, list)
            or any(item not in {"fix_strategy", "component_origin", "fix_source", "fix_selection_policy"} for item in required_controls)
            or not isinstance(required_evidence, list) or not required_evidence or any(not isinstance(item, str) or not item for item in required_evidence)):
        raise ValueError("invalid Profile control or evidence requirements")
    if not isinstance(requirements, Mapping) or type(requirements.get("candidate_binding")) is not bool:
        raise ValueError("invalid Profile candidate binding requirement")
    if not isinstance(candidate, Mapping) or not isinstance(candidate.get("required_fields"), list) or (requirements["candidate_binding"] and not candidate["required_fields"]):
        raise ValueError("invalid Profile candidate constraints")
    for key in ("allowed_component_origins", "allowed_sources"):
        if not isinstance(candidate.get(key), list) or any(not isinstance(item, str) or not item for item in candidate[key]):
            raise ValueError("invalid Profile candidate constraints")
    safety_requirements = ("trusted_target_cve_component_identity", "human_review_required", "conditional_requires_requirements", "static_script_policy")
    if not isinstance(requirements, Mapping) or any(requirements.get(key) is not True for key in safety_requirements):
        raise ValueError("invalid Profile response requirements")
    if (type(requirements.get("minimum_evidence_references")) is not int or requirements["minimum_evidence_references"] < 1
            or type(requirements.get("max_reason_sentences")) is not int or requirements["max_reason_sentences"] < 1
            or requirements.get("unsupported_operations") != "MANUAL_REVIEW"):
        raise ValueError("unsupported Profile response requirements")
    if not isinstance(recognizers, Mapping) or set(recognizers) not in ({"phased", "direct"}, {"phased", "direct", "forbidden"}):
        raise ValueError("invalid Profile remediation recognizers")
    try:
        if not isinstance(recognizers["phased"], list) or not isinstance(recognizers["direct"], list):
            raise ValueError("invalid Profile remediation recognizers")
        for phase, pattern in recognizers["phased"]:
            if not isinstance(phase, str) or not phase:
                raise ValueError("invalid Profile remediation recognizer")
            re.compile(pattern)
        for pattern in recognizers["direct"]:
            re.compile(pattern)
        if "forbidden" in recognizers:
            if not isinstance(recognizers["forbidden"], list):
                raise ValueError("invalid Profile forbidden-operation recognizers")
            for pattern in recognizers["forbidden"]:
                re.compile(pattern)
    except (re.error, TypeError, ValueError) as exc:
        raise ValueError("invalid Profile remediation recognizer") from exc
    return {"allowed_interpreters": list(interpreters), "allowed_contexts": list(contexts),
            "required_evidence": list(required_evidence), "mutation_requirements": [],
            "allowed_component_origins": list(candidate["allowed_component_origins"]),
            "allowed_sources": list(candidate["allowed_sources"])}


def build_compact_response_contract(strategy: str, ecosystem: Any, controls: Mapping[str, Any], mode: str, *, validation_config: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Build a metadata schema; the script is carried separately as raw text."""
    if strategy == "UNIVERSAL_STRATEGY" and validation_config is None:
        validation_config = UNIVERSAL_VALIDATION_CONFIG
    if validation_config is None:
        contract = build_response_contract(strategy, ecosystem, controls, mode)
        profile = contract["strategy_profile"]
    else:
        profile = _validation_profile(validation_config, strategy)
        normalized = normalize_ecosystem(ecosystem)
        contract = {"version": COMPACT_RESPONSE_VERSION, "mode": mode, "strategy": strategy,
                    "ecosystem": normalized, "strategy_profile": profile,
                    "ecosystem_profile": deepcopy(ECOSYSTEM_PROFILES.get(normalized, ECOSYSTEM_PROFILES["unknown"])),
                    "effective_controls": _effective_control_decision(controls, strategy, validation_config["required_controls"], profile),
                    "validation_config": deepcopy(dict(validation_config))}
    string = {"type": "string", "pattern": "\\S"}
    strings = {"type": "array", "items": string}
    candidate_properties = {
        "identity": string, "version": string, "source": string,
        "verification_status": {"enum": ["VERIFIED", "PARTIAL", "UNKNOWN", "CONFLICTING"]},
    }
    if strategy == "ZERO_SHOT_CODE_REPAIR":
        candidate_properties["candidate_id"] = string
    candidate = {"type": "object", "properties": candidate_properties,
                 "required": ["identity", "version", "source", "verification_status"], "additionalProperties": False}
    if validation_config is not None and "candidate_id" in validation_config["candidate_constraints"]["required_fields"]:
        candidate_properties["candidate_id"] = string
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema", "$id": COMPACT_RESPONSE_VERSION,
        "type": "object", "properties": {
            "status": {"enum": ["PATCH_GENERATION", "CONDITIONAL_PATCH_GENERATION", "INFORMATION_REQUIRED", "NO_APPLICABLE_FIX"]},
            "target": string, "cve": string, "strategy": {"const": strategy},
            "components": {**strings, "minItems": 1}, "candidate": candidate,
            "language": {"enum": profile["allowed_interpreters"]}, "context": {"enum": profile["allowed_contexts"]},
            "reason": string, "evidence": strings, "limitations": strings, "recovery": string,
        },
        "required": ["status", "target", "cve", "strategy", "components", "reason", "evidence", "limitations"],
        "allOf": [{"if": {"properties": {"status": {"enum": ["PATCH_GENERATION", "CONDITIONAL_PATCH_GENERATION"]}}},
                   "then": {"required": ["candidate", "language", "context", "recovery"]},
                   "else": {"not": {"required": ["candidate"]}}}],
        "additionalProperties": False,
    }
    if validation_config is not None:
        requirements = validation_config["response_requirements"]
        schema["properties"]["evidence"]["minItems"] = requirements["minimum_evidence_references"]
        schema["properties"]["candidate"]["required"] = list(validation_config["candidate_constraints"]["required_fields"])
        if not requirements["candidate_binding"]:
            schema["allOf"][0]["then"]["required"].remove("candidate")
    contract.update(version=COMPACT_RESPONSE_VERSION, response_schema=schema)
    return contract



def build_direct_response_contract(strategy: str, ecosystem: Any, controls: Mapping[str, Any], mode: str, *, validation_config: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Version 4 carries only candidate selection metadata and a separate script."""
    contract = build_compact_response_contract(strategy, ecosystem, controls, mode, validation_config=validation_config)
    schema = contract["response_schema"]
    schema["$id"] = DIRECT_RESPONSE_VERSION
    props = schema["properties"]
    del props["candidate"]["properties"]["verification_status"]
    if "verification_status" in props["candidate"]["required"]:
        props["candidate"]["required"].remove("verification_status")
    del props["limitations"]
    del props["recovery"]
    props["requirements"] = {"type": "array", "items": {"type": "string", "pattern": "\\S"}}
    schema["required"].remove("limitations")
    schema["required"].append("requirements")
    if mode == "INFORMATION_REQUIRED" and strategy == "ZERO_SHOT_CODE_REPAIR":
        schema["properties"]["status"] = {"const": "INFORMATION_REQUIRED"}
    schema["allOf"][0]["then"]["required"].remove("recovery")
    if validation_config is None or validation_config["response_requirements"]["conditional_requires_requirements"]:
        schema["allOf"].append({"if": {"properties": {"status": {"const": "CONDITIONAL_PATCH_GENERATION"}}},
                                "then": {"properties": {"requirements": {"minItems": 1}}}})
    if strategy == "UNIVERSAL_STRATEGY" or validation_config is not None and validation_config["response_requirements"]["human_review_required"]:
        schema["properties"]["human_review_required"] = {"const": True}
        schema["required"].append("human_review_required")
    if strategy == "UNIVERSAL_STRATEGY":
        schema["properties"]["evidence"]["minItems"] = 1
    if validation_config is not None:
        contract["validation_config"] = deepcopy(dict(validation_config))
    contract["version"] = DIRECT_RESPONSE_VERSION
    return contract


def parse_compact_response(text: str) -> dict[str, Any]:
    """Parse fenced metadata and a separate script without changing script contents."""
    blocks = re.fullmatch(r'\s*```json[ \t]*\r?\n(.*?)\r?\n```[ \t]*(?:\r?\n\s*```(?:[A-Za-z0-9_+.-]*)[ \t]*\r?\n(.*?)\r?\n```[ \t]*)?\s*', text, re.DOTALL | re.IGNORECASE)
    if not blocks:
        raise ValueError("expected a JSON metadata block and optional separate script block")
    metadata = json.loads(blocks.group(1))
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be an object")
    return {"metadata": metadata, "script": blocks.group(2)}


def _validate_compact_response(response: Mapping[str, Any], contract: Mapping[str, Any], available_evidence_refs: Iterable[str] | None) -> ContractValidationResult:
    metadata = response.get("metadata")
    if not isinstance(metadata, Mapping):
        return ContractValidationResult(False, ("metadata must be an object",), policy_assessment="VIOLATED")
    schema_errors = tuple(f"{list(e.path)}: {e.message}" for e in Draft202012Validator(contract["response_schema"]).iter_errors(metadata))
    if schema_errors:
        return ContractValidationResult(False, schema_errors, schema_errors, (), "VIOLATED")
    errors = []
    review = []
    if contract.get("mode") == "INFORMATION_REQUIRED" and contract.get("strategy") == "ZERO_SHOT_CODE_REPAIR" and metadata.get("status") != "INFORMATION_REQUIRED":
        errors.append("readiness is insufficient; response must be INFORMATION_REQUIRED")
    validation_config = contract.get("validation_config")
    response_requirements = validation_config.get("response_requirements", {}) if isinstance(validation_config, Mapping) else {}
    candidate_constraints = validation_config.get("candidate_constraints", {}) if isinstance(validation_config, Mapping) else {}
    trusted = contract.get("trusted_context", {})
    if contract.get("mode") == "INFORMATION_REQUIRED" and metadata.get("status") != "INFORMATION_REQUIRED":
        errors.append("readiness is insufficient; response must be INFORMATION_REQUIRED")
    max_reason_sentences = response_requirements.get("max_reason_sentences", 3)
    if contract.get("version") == DIRECT_RESPONSE_VERSION and len(re.split(r"(?<=[.!?])\s+", metadata["reason"].strip())) > max_reason_sentences:
        errors.append("reason must contain at most three sentences")
    if response_requirements.get("trusted_target_cve_component_identity", True):
        for key in ("target", "cve"):
            if trusted.get(key) and metadata[key] != trusted[key]:
                errors.append(f"response {key} does not match generation input")
        if trusted.get("components") and not set(metadata["components"]).issubset(set(trusted["components"])):
            errors.append("response names an unrelated affected component")
    refs = available_evidence_refs if available_evidence_refs is not None else trusted.get("evidence_refs")
    if refs is not None:
        errors.extend(f"invalid evidence reference: {ref}" for ref in set(metadata["evidence"]) - set(refs))
    elif contract.get("version") == DIRECT_RESPONSE_VERSION and metadata["evidence"]:
        review.append("evidence references cannot be checked without supplied reference IDs")
    executable = metadata["status"] in {"PATCH_GENERATION", "CONDITIONAL_PATCH_GENERATION"}
    script = response.get("script")
    if not executable:
        if script is not None:
            errors.append("non-executable response must not contain a script")
    elif not isinstance(script, str) or not script.strip():
        errors.append("executable response requires a script")
    else:
        controls = contract.get("effective_controls", {})
        if not controls.get("executable_response_allowed"):
            errors.append("executable response is not allowed while required controls are unresolved")
        values = controls.get("values", {})
        source = values.get("fix_source", {})
        for field, allowed in (("component_origin", "allowed_component_origins"), ("fix_source", "allowed_sources")):
            item = values.get(field, {})
            accepted = contract["strategy_profile"].get(allowed, ())
            if accepted and item.get("status") == "SET" and item.get("value") not in accepted:
                errors.append(f"{field} conflicts with strategy")
        if source.get("status") == "SET" and metadata["candidate"]["source"] != source.get("value"):
            errors.append("candidate source conflicts with effective controls")
        allowed_sources = candidate_constraints.get("allowed_sources", contract["strategy_profile"].get("allowed_sources", ()))
        if allowed_sources and metadata["candidate"]["source"] not in allowed_sources:
            errors.append("candidate source is not allowed by the selected validation configuration")
        candidate_ids = trusted.get("candidate_ids")
        if response_requirements.get("candidate_binding", True) or metadata.get("candidate") is not None:
            candidates = trusted.get("candidates")
            if isinstance(candidates, list):
                candidate_id = metadata["candidate"].get("candidate_id")
                bound = next((item for item in candidates if item.get("candidate_id") == candidate_id), None) if isinstance(candidates, list) and candidate_id else None
                known_refs = set(refs or ())
                if (bound is None or bound.get("identity_state") != "VERIFIED" or not bound.get("provenance_refs")
                        or not set(bound.get("provenance_refs", ())).issubset(known_refs)):
                    errors.append("candidate is not bound to a verified evidence identity")
                elif metadata["candidate"]["identity"] not in (bound.get("canonical_attributes"), bound.get("attributes"), bound.get("identity_key"), bound.get("candidate_key"), bound.get("display_name"), bound.get("name"), bound.get("purl")):
                    errors.append("candidate identity conflicts with verified evidence")
                elif not bound.get("version") or metadata["candidate"]["version"] != bound["version"]:
                    errors.append("candidate version is missing from or conflicts with verified evidence")
            elif contract.get("strategy") == "ZERO_SHOT_CODE_REPAIR":
                errors.append("verified candidate evidence identities are unavailable")
            elif isinstance(candidate_ids, list) and metadata["candidate"].get("candidate_id") not in candidate_ids:
                errors.append("candidate is not bound to verified evidence")
        language = metadata["language"]
        try:
            if language == "PYTHON":
                ast.parse(script)
            else:
                parsed = subprocess.run(["/bin/sh" if language == "POSIX_SH" else "/bin/bash", "-n"], input=script, text=True, capture_output=True, timeout=5)
                if parsed.returncode:
                    errors.append("shell syntax: " + parsed.stderr.strip())
        except SyntaxError as exc:
            errors.append(f"python syntax line {exc.lineno}: {exc.msg}")
        except (OSError, subprocess.SubprocessError):
            review.append("syntax checker unavailable")
        if response_requirements.get("static_script_policy", contract.get("strategy") == "UNIVERSAL_STRATEGY"):
            errors.extend(static_validate_script(str(language), script))
        if response_requirements.get("human_review_required", contract.get("strategy") == "UNIVERSAL_STRATEGY"):
            review.append("executable remediation proposal requires human review")
        # shortcut: recognizers cannot infer arbitrary program semantics; review unrecognized steps.
        commands = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
        normalized = commands.replace("\\\n", " ")
        if contract.get("version") == DIRECT_RESPONSE_VERSION:
            recognizers = validation_config.get("remediation_step_recognizers", {}) if validation_config is not None else {}
            patterns = (recognizers["direct"] if validation_config is not None else _DIRECT_STEPS.get(contract["strategy"], ()))
            for pattern in recognizers.get("forbidden", ()):
                if re.search(pattern, normalized, re.I):
                    errors.append("script contains a strategy-forbidden operation")
            found = [bool(re.search(pattern, normalized, re.I)) for pattern in patterns]
            if contract.get("strategy") == "UNIVERSAL_STRATEGY" and not patterns:
                review.append("universal remediation operation requires manual review")
            elif patterns and not all(found):
                lines_to_check = [line.strip() for line in normalized.splitlines() if line.strip()]
                known = all(re.match(r"^(?:set\s+-[a-zA-Z]+|echo\b|printf\b|true\b|:)\b", line)
                            or any(re.search(pattern, line, re.I) for pattern in patterns) for line in lines_to_check)
                if known:
                    errors.append("missing required remediation operation")
                else:
                    review.append("unrecognized remediation operation")
            if found and found[0]:
                mutation = normalized[re.search(patterns[0], normalized, re.I).start():].split("\n", 1)[0]
                identities = [*metadata["components"], metadata["candidate"]["identity"]]
                if not any(identity.casefold() in mutation.casefold() for identity in identities):
                    if contract["strategy"] == "PACKAGE_CHANGE" and "$" not in mutation:
                        errors.append("package transaction does not identify an affected component or candidate")
                    else:
                        review.append("mutation relevance requires manual review")
            if language in {"POSIX_SH", "BASH"}:
                lines = [line.strip() for line in normalized.splitlines() if line.strip()]
                guarded = bool(lines and re.match(r"^set\s+-[a-zA-Z]*e[a-zA-Z]*(?:\s|$)", lines[0]))
                single = len(lines) == 1 and not re.search(r"(?<!&);|\|\|", lines[0])
                chained = len(lines) == 1 and "&&" in lines[0] and "||" not in lines[0]
                if not (guarded or single or chained) or re.search(r"\|\||(?<!\|)\|(?!\|)|(?<!&)&(?!&)|(?:^|[;\n])\s*!\s|\bexit\s+0\b|(?m:^\s*set\s+(?:\+[a-zA-Z]*e|\+o\s+errexit))|(?m:^\s*(?:if|while|until|for)\b)", normalized):
                    review.append("failure propagation requires manual review")
            else:
                review.append("Python failure propagation requires manual review")
        elif contract.get("version") != DIRECT_RESPONSE_VERSION:
            for phase, pattern in _STRATEGY_STEPS.get(contract["strategy"], ()):
                if not re.search(pattern, normalized, re.I):
                    review.append(f"unrecognized or missing {phase.lower()} step: {pattern}")
    if errors:
        return ContractValidationResult(False, tuple(errors), (), tuple(errors), "VIOLATED")
    if review:
        return ContractValidationResult(False, tuple(review), (), tuple(review), "MANUAL_REVIEW")
    return ContractValidationResult(True, (), policy_assessment="CONSISTENT")

__all__ += ["COMPACT_RESPONSE_VERSION", "DIRECT_RESPONSE_VERSION", "build_compact_response_contract", "build_direct_response_contract", "parse_compact_response"]
