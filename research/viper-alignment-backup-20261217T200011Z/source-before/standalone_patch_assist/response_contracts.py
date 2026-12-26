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

STRATEGY_PROFILES: dict[str, dict[str, Any]] = {
    "PACKAGE_CHANGE": {
        "allowed_interpreters": ["POSIX_SH", "BASH"],
        "allowed_contexts": ["TARGET_CONTAINER"],
        "required_evidence": ["vulnerability", "component", "target", "package_manager"],
        "mutation_requirements": ["package-manager transaction", "post-change package state"],
        "allowed_component_origins": ["OS_PACKAGE", "PACKAGE", "INSTALLED"],
        "allowed_sources": ["PACKAGE_REPOSITORY", "VENDOR_REPOSITORY"],
    },
    "DEPENDENCY_CHANGE": {
        "allowed_interpreters": ["POSIX_SH", "BASH", "PYTHON"],
        "allowed_contexts": ["MAVEN_PROJECT", "TARGET_IMAGE_BUILD", "BUILD_CONTEXT"],
        "required_evidence": ["vulnerability", "component", "manifest", "dependency constraints"],
        "mutation_requirements": ["manifest or lockfile change", "dependency resolution"],
        "allowed_component_origins": ["SOURCE_MANIFEST", "DEPENDENCY"],
        "allowed_sources": ["MAVEN_REGISTRY", "PACKAGE_REPOSITORY", "VENDOR_REPOSITORY"],
    },
    "ARTIFACT_REPLACEMENT": {
        "allowed_interpreters": ["POSIX_SH", "BASH", "PYTHON"],
        "allowed_contexts": ["TARGET_CONTAINER", "TARGET_IMAGE_BUILD", "MAVEN_PROJECT"],
        "required_evidence": ["vulnerability", "installed occurrence", "artifact", "placement"],
        "mutation_requirements": ["integrity check", "bounded replacement", "post-change placement"],
        "allowed_component_origins": ["ARTIFACT", "INSTALLED"],
        "allowed_sources": ["LOCAL_ARTIFACT", "MAVEN_REGISTRY", "VENDOR_REPOSITORY"],
    },
    "BASE_IMAGE_CHANGE": {
        "allowed_interpreters": ["POSIX_SH", "BASH"],
        "allowed_contexts": ["BUILD_CONTEXT", "TARGET_IMAGE_BUILD"],
        "required_evidence": ["vulnerability", "target image", "base image", "platform"],
        "mutation_requirements": ["pinned base reference", "rebuild", "after-scan"],
        "allowed_component_origins": ["BASE_IMAGE", "IMAGE"],
        "allowed_sources": ["BASE_IMAGE_REGISTRY", "CONTAINER_REGISTRY", "VENDOR_REPOSITORY"],
    },
}

ECOSYSTEM_PROFILES: dict[str, dict[str, Any]] = {
    "debian": {"allowed_contexts": ["TARGET_CONTAINER"]},
    "alpine": {"allowed_contexts": ["TARGET_CONTAINER"]},
    "redhat": {"allowed_contexts": ["TARGET_CONTAINER"]},
    "maven": {"allowed_contexts": ["MAVEN_PROJECT", "TARGET_IMAGE_BUILD", "BUILD_CONTEXT"]},
    "java": {"allowed_contexts": ["MAVEN_PROJECT", "TARGET_IMAGE_BUILD", "BUILD_CONTEXT"]},
    "container": {"allowed_contexts": ["BUILD_CONTEXT", "TARGET_IMAGE_BUILD"]},
    "unknown": {"allowed_contexts": []},
}

# Bounded recognizers describe supported examples, not arbitrary script semantics.
_STRATEGY_STEPS = {
    "PACKAGE_CHANGE": [("MUTATION", r"\b(?:apt(?:-get)?|apk|dnf|yum|rpm)\b.*\b(?:install|upgrade|update)\b"), ("VALIDATION", r"\b(?:dpkg-query\s+-W|dpkg\s+-s|rpm\s+-q|apk\s+info|apt-cache\s+policy)\b")],
    "DEPENDENCY_CHANGE": [("MUTATION", r"\b(?:sed|python3?|perl)\b.*\b(?:pom\.xml|package\.json|requirements\.txt|lock)\b"), ("VALIDATION", r"\b(?:mvn|npm|pip)\b.*\b(?:resolve|install)\b"), ("VALIDATION", r"\b(?:mvn|npm|pip)\b.*\b(?:tree|verify|test|check)\b")],
    "ARTIFACT_REPLACEMENT": [("PREFLIGHT", r"\b(?:sha256sum|sha512sum)\b.*(?:\s-c\b|\s--check\b)"), ("MUTATION", r"\b(?:cp|install|mv)\b"), ("VALIDATION", r"\b(?:sha256sum|sha512sum|test)\b")],
    "BASE_IMAGE_CHANGE": [("MUTATION", r"\b(?:sed|python3?|perl)\b.*\bFROM\b.*\bDockerfile\b"), ("VALIDATION", r"\b(?:docker|podman)\s+build\b"), ("VALIDATION", r"\b(?:docker|podman)\s+(?:inspect|image inspect)\b|\b(?:trivy|grype)\b")],
}


def normalize_ecosystem(value: Any) -> str:
    """Return a comparison alias without changing the original evidence."""

    raw = str(value or "unknown").strip().casefold()
    return _ECOSYSTEM_ALIASES.get(raw, raw or "unknown")


def _control_value(value: Any) -> tuple[str, str]:
    if isinstance(value, Mapping):
        return str(value.get("value", "UNSPECIFIED")), str(value.get("status", "UNSET"))
    raw = str(value or "UNSPECIFIED")
    return raw, "SET" if raw not in {"UNSPECIFIED", "UNKNOWN", ""} else "UNSET"


def _effective_control_decision(controls: Mapping[str, Any]) -> dict[str, Any]:
    required = ("fix_strategy", "component_origin", "fix_source", "fix_selection_policy")
    values: dict[str, dict[str, str]] = {}
    missing: list[str] = []
    for name in required:
        value, status = _control_value(controls.get(name))
        values[name] = {"value": value, "status": status}
        if status != "SET" or value in {"UNSPECIFIED", "UNKNOWN", ""}:
            missing.append(name)
    strategy = values["fix_strategy"]["value"]
    profile = STRATEGY_PROFILES.get(strategy, {})
    incompatible: list[str] = []
    origin = values["component_origin"]["value"]
    source = values["fix_source"]["value"]
    if profile and origin not in profile.get("allowed_component_origins", ()):
        incompatible.append(f"component_origin={origin}")
    if profile and source not in profile.get("allowed_sources", ()):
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


def _candidate_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "required": ["candidate_id", "candidate_type", "identity", "version", "source", "verification_status"],
        "properties": {
            "candidate_id": {"type": "string", "minLength": 1},
            "candidate_type": {"type": "string", "enum": ["PACKAGE", "DEPENDENCY", "ARTIFACT", "BASE_IMAGE"]},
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


def _old_command_properties() -> dict[str, Any]:
    return {
        "remediation_summary": {"type": "string", "minLength": 1},
        "selected_or_recommended_candidate": _candidate_schema(),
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
    if ecosystem_profile["allowed_contexts"]:
        contexts = [item for item in contexts if item in ecosystem_profile["allowed_contexts"]]
    decision = _effective_control_decision(controls)
    properties = _old_command_properties()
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
                "candidate": _candidate_schema(),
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


def build_response_contract(strategy: str, ecosystem: Any, controls: Mapping[str, Any], mode: str) -> dict[str, Any]:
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
    schema["x-contract"] = {
        **dict(schema.get("x-contract", {})),
        "mode": mode,
        "strategy": strategy,
        "ecosystem": normalized,
        "effective_controls": _effective_control_decision(controls),
    }
    return {
        "version": RESPONSE_CONTRACT_VERSION,
        "mode": mode,
        "strategy": strategy,
        "ecosystem": normalized,
        "effective_controls": _effective_control_decision(controls),
        "strategy_profile": deepcopy(STRATEGY_PROFILES[strategy]),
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
    executable = bool(controls.get("executable_response_allowed")) and mode != "INFORMATION_REQUIRED"
    if executable:
        response_state = "PATCH_GENERATION, CONDITIONAL_PATCH_GENERATION, INFORMATION_REQUIRED or NO_APPLICABLE_FIX"
        script_line = "For executable states return a non-empty remediation_script and follow the interpreter, entrypoint, execution context, candidate and evidence rules. If no justified script exists, return INFORMATION_REQUIRED or NO_APPLICABLE_FIX without a script or candidate."
        remediation_line = "REMEDIATION_PLAN: put the exact target image reference in target_scope, distinguish installed occurrence from remediation candidate, bind the candidate to its source/location/digest/compatibility and explain the selection rationale."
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
        "SUPPORTED_STEP_CHECKS: ordered commands must include these phase and command patterns: " + "; ".join(phase + " " + pattern for phase, pattern in _STRATEGY_STEPS.get(strategy, ())) + ". Package and artifact mutation commands, or dependency validation commands, must name an affected component. These checks do not establish execution safety.",
        "ECOSYSTEM_PROFILE: ecosystem=" + str(contract.get("ecosystem", "unknown")) + "; allowed execution contexts=" + ", ".join(str(item) for item in ecosystem_profile.get("allowed_contexts", ())) + ".",
        "EVIDENCE_AND_ASSESSMENT: for executable responses put the exact target reference in target_context.target, CVE in vulnerability_context.id, and affected component names in affected_components. Cite supplied evidence, retain provenance and conflicts, and separate observations from assessment.",
        verification_line,
        "EFFECTIVE_CONTROL_RULE: all four user-authoritative controls must be SET for an executable response; otherwise use INFORMATION_REQUIRED while preserving non-critical uncertainty.",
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
        elif (candidate.get("source", {}).get("kind") != decision.get("values", {}).get("fix_source", {}).get("value")
              or candidate != response["remediation_plan"]["candidate"]):
            policy_errors.append("candidate source or remediation plan conflicts with effective controls")
        if isinstance(candidate, Mapping) and candidate.get("candidate_type") != {
            "PACKAGE_CHANGE": "PACKAGE", "DEPENDENCY_CHANGE": "DEPENDENCY",
            "ARTIFACT_REPLACEMENT": "ARTIFACT", "BASE_IMAGE_CHANGE": "BASE_IMAGE",
        }.get(strategy):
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


def build_compact_response_contract(strategy: str, ecosystem: Any, controls: Mapping[str, Any], mode: str) -> dict[str, Any]:
    """Build a metadata schema; the script is carried separately as raw text."""
    contract = build_response_contract(strategy, ecosystem, controls, mode)
    profile = contract["strategy_profile"]
    string = {"type": "string", "pattern": "\\S"}
    strings = {"type": "array", "items": string}
    candidate = {"type": "object", "properties": {
        "identity": string, "version": string, "source": string,
        "verification_status": {"enum": ["VERIFIED", "PARTIAL", "UNKNOWN", "CONFLICTING"]},
    }, "required": ["identity", "version", "source", "verification_status"], "additionalProperties": False}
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
    contract.update(version=COMPACT_RESPONSE_VERSION, response_schema=schema)
    return contract



def build_direct_response_contract(strategy: str, ecosystem: Any, controls: Mapping[str, Any], mode: str) -> dict[str, Any]:
    """Version 4 carries only candidate selection metadata and a separate script."""
    contract = build_compact_response_contract(strategy, ecosystem, controls, mode)
    schema = contract["response_schema"]
    schema["$id"] = DIRECT_RESPONSE_VERSION
    props = schema["properties"]
    del props["candidate"]["properties"]["verification_status"]
    props["candidate"]["required"].remove("verification_status")
    del props["limitations"]
    del props["recovery"]
    props["requirements"] = {"type": "array", "items": {"type": "string", "pattern": "\\S"}}
    schema["required"].remove("limitations")
    schema["required"].append("requirements")
    schema["allOf"][0]["then"]["required"].remove("recovery")
    schema["allOf"].append({"if": {"properties": {"status": {"const": "CONDITIONAL_PATCH_GENERATION"}}},
                            "then": {"properties": {"requirements": {"minItems": 1}}}})
    contract["version"] = DIRECT_RESPONSE_VERSION
    return contract


_DIRECT_STEPS = {
    "PACKAGE_CHANGE": (r"\b(?:apt(?:-get)?|apk|dnf|yum|rpm|zypper)\b[^\n]*(?:install|upgrade)\b",),
    "DEPENDENCY_CHANGE": (r"\b(?:sed|python3?|perl|xmlstarlet|npm|yarn|mvn)\b[^\n]*(?:pom\.xml|package\.json|requirements\.txt|lock|versions:set|install|add)", r"\b(?:mvn|npm|pip|yarn|gradle)\b[^\n]*(?:resolve|install|build|package|compile)\b"),
    "ARTIFACT_REPLACEMENT": (r"\b(?:cp|install|mv)\b",),
    "BASE_IMAGE_CHANGE": (r"\b(?:sed|python3?|perl)\b[^\n]*FROM[^\n]*Dockerfile\b", r"\b(?:docker|podman)\s+build\b"),
}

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
    trusted = contract.get("trusted_context", {})
    if contract.get("version") == DIRECT_RESPONSE_VERSION and len(re.split(r"(?<=[.!?])\s+", metadata["reason"].strip())) > 3:
        errors.append("reason must contain at most three sentences")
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
        values = controls.get("values", {})
        source = values.get("fix_source", {})
        for field, allowed in (("component_origin", "allowed_component_origins"), ("fix_source", "allowed_sources")):
            item = values.get(field, {})
            if item.get("status") == "SET" and item.get("value") not in contract["strategy_profile"][allowed]:
                errors.append(f"{field} conflicts with strategy")
        if source.get("status") == "SET" and metadata["candidate"]["source"] != source.get("value"):
            errors.append("candidate source conflicts with effective controls")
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
        # shortcut: recognizers cannot infer arbitrary program semantics; review unrecognized steps.
        commands = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
        normalized = commands.replace("\\\n", " ")
        if contract.get("version") == DIRECT_RESPONSE_VERSION:
            patterns = _DIRECT_STEPS.get(contract["strategy"], ())
            found = [bool(re.search(pattern, normalized, re.I)) for pattern in patterns]
            if not all(found):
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
        else:
            for phase, pattern in _STRATEGY_STEPS.get(contract["strategy"], ()):
                if not re.search(pattern, normalized, re.I):
                    review.append(f"unrecognized or missing {phase.lower()} step: {pattern}")
    if errors:
        return ContractValidationResult(False, tuple(errors), (), tuple(errors), "VIOLATED")
    if review:
        return ContractValidationResult(False, tuple(review), (), tuple(review), "MANUAL_REVIEW")
    return ContractValidationResult(True, (), policy_assessment="CONSISTENT")

__all__ += ["COMPACT_RESPONSE_VERSION", "DIRECT_RESPONSE_VERSION", "build_compact_response_contract", "build_direct_response_contract", "parse_compact_response"]
