"""Deterministic, bounded configuration for standalone patch prompts."""

from __future__ import annotations

import json
from copy import deepcopy
from dataclasses import dataclass, field, fields
from enum import Enum
from types import MappingProxyType
from typing import Any, Mapping
from ..strategy_config import STRATEGIES


PROMPT_CONFIG_VERSION = "1.0.0"
DEFAULT_OBJECTIVE = "PATCH_COMMAND_GENERATION"
DEFAULT_READINESS = "INFORMATION_REQUIRED"


class PromptObjective(str, Enum):
    """Supported prompt outcomes, ordered from analysis to command drafting."""

    CANDIDATE_ANALYSIS = "CANDIDATE_ANALYSIS"
    PATCH_PROPOSAL = "PATCH_PROPOSAL"
    PATCH_COMMAND_GENERATION = "PATCH_COMMAND_GENERATION"


class PromptReadiness(str, Enum):
    """Prompt output readiness states.

    ``READY`` is intentionally generic for callers that already use a ready
    state.  ``READY_FOR_COMMAND_GENERATION`` and ``PATCH_GENERATION`` are
    explicit command-generation spellings; neither is inferred from evidence.
    """

    READY = "READY"
    READY_FOR_COMMAND_GENERATION = "READY_FOR_COMMAND_GENERATION"
    PATCH_GENERATION = "PATCH_GENERATION"
    INFORMATION_REQUIRED = "INFORMATION_REQUIRED"


# Short aliases keep the config API consistent with the existing resolver
# models while retaining the more descriptive public names above.
Objective = PromptObjective
Readiness = PromptReadiness

ALLOWED_STRATEGIES = frozenset(STRATEGIES)
PROFILE_COMPOSITION_STRATEGY = "PROFILE_COMPOSITION"
ALLOWED_PROMPT_STRATEGIES = ALLOWED_STRATEGIES | {PROFILE_COMPOSITION_STRATEGY}
ALLOWED_MODES = frozenset({"ANALYSIS", "PROPOSAL", "REVIEW"})
ALLOWED_FORMATS = frozenset({"JSON", "MARKDOWN"})
ALLOWED_OBJECTIVES = frozenset(item.value for item in PromptObjective)
ALLOWED_READINESS = frozenset(item.value for item in PromptReadiness)
COMMAND_GENERATION_READINESS = frozenset({
    PromptReadiness.READY_FOR_COMMAND_GENERATION.value,
    PromptReadiness.PATCH_GENERATION.value,
})
CONTROL_NAMES = (
    "fix_strategy",
    "component_origin",
    "fix_source",
    "fix_selection_policy",
)
UNSPECIFIED = "UNSPECIFIED"
UNSPECIFIED_CONTROL = UNSPECIFIED
DEFAULT_UNSPECIFIED_CONTROLS = {name: UNSPECIFIED for name in CONTROL_NAMES}
ALLOWED_FIX_SELECTION_POLICIES = frozenset({
    "MINIMUM_FIXED",
    "LATEST_IN_BRANCH",
    "LATEST_STABLE",
    "MAXIMUM_COMPATIBILITY",
    "MINIMUM_CHANGE",
    UNSPECIFIED,
})
PROVENANCE_FIELDS = frozenset({
    "source_id",
    "source_kind",
    "locator",
    "acquisition_id",
    "snapshot_id",
    "content_id",
    "captured_at",
    "digest",
})
DEFAULT_SOURCE_REQUIREMENTS = ("source_id", "source_kind", "locator")
MIN_PROMPT_CHARS = 1
MAX_PROMPT_CHARS = 64_000
MIN_OUTPUT_CHARS = 1
MAX_OUTPUT_CHARS = 16_000


class PromptConfigError(ValueError):
    """Raised when prompt configuration or text limits are invalid."""


def _bounded_text(value: Any, name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value):
        raise PromptConfigError(f"{name} must be a non-empty string")
    if any(ord(char) < 32 and char not in "\n\t" for char in value):
        raise PromptConfigError(f"{name} contains unsupported control characters")
    return value


def _bounded_int(value: Any, name: str, lower: int, upper: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not lower <= value <= upper:
        raise PromptConfigError(f"{name} must be between {lower} and {upper}")
    return value


def _string_tuple(value: Any, name: str, allowed: frozenset[str] | None = None) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise PromptConfigError(f"{name} must be a list or tuple")
    result = tuple(_bounded_text(item, f"{name}[{index}]") for index, item in enumerate(value))
    if len(result) != len(set(result)):
        raise PromptConfigError(f"{name} must not contain duplicates")
    if allowed is not None:
        invalid = set(result) - allowed
        if invalid:
            raise PromptConfigError(f"{name} contains unsupported values: {sorted(invalid)}")
    return result


def _value(value: Any) -> Any:
    return value.value if isinstance(value, Enum) else value


def _response_schema_for(objective: Any, readiness: Any) -> dict[str, Any]:
    objective = _value(objective)
    readiness = _value(readiness)
    if objective not in ALLOWED_OBJECTIVES:
        raise PromptConfigError(f"objective must be one of {sorted(ALLOWED_OBJECTIVES)}")
    if readiness not in ALLOWED_READINESS:
        raise PromptConfigError(f"readiness must be one of {sorted(ALLOWED_READINESS)}")
    if readiness in COMMAND_GENERATION_READINESS and objective != DEFAULT_OBJECTIVE:
        raise PromptConfigError(
            "command-generation readiness requires objective='PATCH_COMMAND_GENERATION'"
        )
    if readiness == PromptReadiness.INFORMATION_REQUIRED.value:
        return deepcopy(INFORMATION_REQUIRED_RESPONSE_SCHEMA)
    if objective == PromptObjective.PATCH_COMMAND_GENERATION.value:
        return deepcopy(READY_COMMAND_GENERATION_RESPONSE_SCHEMA)
    if objective == PromptObjective.PATCH_PROPOSAL.value:
        required = (
            "remediation_summary",
            "selected_or_recommended_candidate",
            "candidate_selection_rationale",
            "evidence_references",
            "preconditions",
            "compatibility_risks",
            "unresolved_limitations",
        )
    else:
        required = (
            "candidate_analysis",
            "candidate_comparisons",
            "evidence_references",
            "selection_constraints",
            "unresolved_limitations",
        )
    return {
        "type": "object",
        "required": list(required),
        "properties": {name: {} for name in required},
        "additionalProperties": False,
    }


# These schemas are deliberately proposal-only. A ready response may contain
# an executable remediation script and supporting commands, but the schema
# does not grant execution or approval authority.
INFORMATION_REQUIRED_RESPONSE_SCHEMA = {
    "type": "object",
    "required": ["missing_information"],
    "properties": {
        "missing_information": {"type": "array", "items": {"type": "object"}},
        "reason": {"type": "string"},
        "suggested_evidence_source": {"type": "array", "items": {"type": "string"}},
        "required_evidence": {"type": "array", "items": {"type": "string"}},
    },
    "additionalProperties": False,
}
READY_COMMAND_GENERATION_RESPONSE_SCHEMA = {
    "type": "object",
    "required": [
        "remediation_summary",
        "selected_or_recommended_candidate",
        "candidate_selection_rationale",
        "evidence_references",
        "preconditions",
        "remediation_script",
        "script_language",
        "ordered_patch_commands",
        "expected_changes",
        "compatibility_risks",
        "validation_commands",
        "rollback_or_recovery",
        "unresolved_limitations",
    ],
    "properties": {
        "remediation_summary": {"type": "string"},
        "selected_or_recommended_candidate": {},
        "candidate_selection_rationale": {"type": "string"},
        "evidence_references": {"type": "array", "items": {"type": "string"}},
        "preconditions": {"type": "array", "items": {"type": "string"}},
        "remediation_script": {"type": "string"},
        "script_language": {"type": "string"},
        "ordered_patch_commands": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["order", "command", "purpose", "execution_context", "expected_changes"],
                "properties": {
                    "order": {"type": "integer", "minimum": 1},
                    "command": {"type": "string"},
                    "purpose": {"type": "string"},
                    "execution_context": {"type": "string"},
                    "expected_changes": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
        "expected_changes": {"type": "array", "items": {"type": "string"}},
        "compatibility_risks": {"type": "array", "items": {"type": "string"}},
        "validation_commands": {"type": "array", "items": {"type": "string"}},
        "rollback_or_recovery": {"type": "array", "items": {"type": "string"}},
        "unresolved_limitations": {"type": "array", "items": {"type": "string"}},
    },
    "additionalProperties": False,
}


def response_schema_for(objective: Any, readiness: Any) -> dict[str, Any]:
    """Return a copy of the response JSON schema for an explicit state."""

    return _response_schema_for(objective, readiness)


def _controls(value: Any, strategy: str) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise PromptConfigError("controls must be a mapping")
    unknown = set(value) - set(CONTROL_NAMES)
    if unknown:
        raise PromptConfigError(f"controls contain unsupported fields: {sorted(unknown)}")
    result = dict(DEFAULT_UNSPECIFIED_CONTROLS)
    for name, raw in value.items():
        item = _bounded_text(raw, f"controls.{name}")
        if name == "fix_strategy" and item not in ALLOWED_STRATEGIES | {UNSPECIFIED}:
            raise PromptConfigError(f"controls.fix_strategy must be one of {sorted(ALLOWED_STRATEGIES | {UNSPECIFIED})}")
        if name == "fix_selection_policy" and item not in ALLOWED_FIX_SELECTION_POLICIES:
            raise PromptConfigError(f"controls.fix_selection_policy must be one of {sorted(ALLOWED_FIX_SELECTION_POLICIES)}")
        result[name] = item
    if result["fix_strategy"] not in {UNSPECIFIED, strategy}:
        raise PromptConfigError("controls.fix_strategy must match strategy when specified")
    return result


@dataclass(frozen=True, slots=True)
class PromptConfig:
    """Versioned policy for one deterministic prompt assembly request."""

    version: str = PROMPT_CONFIG_VERSION
    strategy: str = "PACKAGE_CHANGE"
    mode: str = "PROPOSAL"
    format: str = "JSON"
    max_prompt_chars: int = 64_000
    max_output_chars: int = 16_000
    require_provenance: bool = True
    source_requirements: tuple[str, ...] = DEFAULT_SOURCE_REQUIREMENTS
    safe_replay: bool = False
    objective: str = DEFAULT_OBJECTIVE
    readiness: str = DEFAULT_READINESS
    controls: Mapping[str, str] = field(default_factory=lambda: dict(DEFAULT_UNSPECIFIED_CONTROLS))
    response_schema: Mapping[str, Any] | None = None
    profile_id: str | None = None
    research_strategy_id: str | None = None
    execution_mechanism_id: str | None = None

    def __post_init__(self) -> None:
        if self.version != PROMPT_CONFIG_VERSION:
            raise PromptConfigError(f"version must be {PROMPT_CONFIG_VERSION!r}")
        if self.strategy not in ALLOWED_PROMPT_STRATEGIES:
            raise PromptConfigError(f"strategy must be one of {sorted(ALLOWED_PROMPT_STRATEGIES)}")
        identity = (self.profile_id, self.research_strategy_id, self.execution_mechanism_id)
        if self.strategy == PROFILE_COMPOSITION_STRATEGY:
            if not all(isinstance(value, str) and value.strip() for value in identity[:2]) or self.execution_mechanism_id is not None:
                raise PromptConfigError("Profile composition requires profile_id and research_strategy_id without an execution mechanism")
        elif any(value is not None for value in identity):
            if not all(isinstance(value, str) and value.strip() for value in identity):
                raise PromptConfigError("profile_id, research_strategy_id and execution_mechanism_id must be set together")
            if self.execution_mechanism_id != self.strategy:
                raise PromptConfigError("strategy must match execution_mechanism_id for a profile generation variant")
        if self.mode not in ALLOWED_MODES:
            raise PromptConfigError(f"mode must be one of {sorted(ALLOWED_MODES)}")
        if self.format not in ALLOWED_FORMATS:
            raise PromptConfigError(f"format must be one of {sorted(ALLOWED_FORMATS)}")
        objective = _value(self.objective)
        if objective not in ALLOWED_OBJECTIVES:
            raise PromptConfigError(f"objective must be one of {sorted(ALLOWED_OBJECTIVES)}")
        readiness = _value(self.readiness)
        if readiness not in ALLOWED_READINESS:
            raise PromptConfigError(f"readiness must be one of {sorted(ALLOWED_READINESS)}")
        expected_schema = _response_schema_for(objective, readiness)
        if self.response_schema is not None:
            if not isinstance(self.response_schema, Mapping) or dict(self.response_schema) != expected_schema:
                raise PromptConfigError("response_schema does not match objective/readiness")
        _bounded_int(self.max_prompt_chars, "max_prompt_chars", MIN_PROMPT_CHARS, MAX_PROMPT_CHARS)
        _bounded_int(self.max_output_chars, "max_output_chars", MIN_OUTPUT_CHARS, MAX_OUTPUT_CHARS)
        if not isinstance(self.require_provenance, bool):
            raise PromptConfigError("require_provenance must be boolean")
        requirements = _string_tuple(self.source_requirements, "source_requirements", PROVENANCE_FIELDS)
        if self.require_provenance and not requirements:
            raise PromptConfigError("source_requirements cannot be empty when provenance is required")
        if not isinstance(self.safe_replay, bool):
            raise PromptConfigError("safe_replay must be boolean")
        if self.safe_replay and not self.require_provenance:
            raise PromptConfigError("safe_replay requires require_provenance=True")
        controls = _controls(self.controls, self.strategy)
        object.__setattr__(self, "objective", objective)
        object.__setattr__(self, "readiness", readiness)
        object.__setattr__(self, "source_requirements", requirements)
        object.__setattr__(self, "controls", MappingProxyType(controls))
        object.__setattr__(self, "response_schema", MappingProxyType(expected_schema))

    @property
    def required_provenance_fields(self) -> tuple[str, ...]:
        """Compatibility spelling for callers that name the fields explicitly."""

        return self.source_requirements

    @property
    def unspecified_controls(self) -> tuple[str, ...]:
        """Return controls that remain explicitly unresolved by the user."""

        return tuple(name for name in CONTROL_NAMES if self.controls[name] == UNSPECIFIED)

    def response_schema_metadata(self) -> dict[str, Any]:
        """Return independent, machine-readable response schema metadata."""

        return deepcopy(dict(self.response_schema))

    def validate_limits(self, prompt: str, output: str) -> None:
        """Reject prompt/output text that exceeds this configuration's bounds."""

        _bounded_text(prompt, "prompt", allow_empty=True)
        _bounded_text(output, "output", allow_empty=True)
        if len(prompt) > self.max_prompt_chars:
            raise PromptConfigError("prompt exceeds max_prompt_chars")
        if len(output) > self.max_output_chars:
            raise PromptConfigError("output exceeds max_output_chars")

    def to_dict(self) -> dict[str, Any]:
        result = {
            "version": self.version,
            "strategy": self.strategy,
            "mode": self.mode,
            "format": self.format,
            "objective": self.objective,
            "readiness": self.readiness,
            "max_prompt_chars": self.max_prompt_chars,
            "max_output_chars": self.max_output_chars,
            "require_provenance": self.require_provenance,
            "source_requirements": list(self.source_requirements),
            "safe_replay": self.safe_replay,
            "controls": dict(self.controls),
            "response_schema": self.response_schema_metadata(),
        }
        if self.profile_id is not None:
            result.update(profile_id=self.profile_id, research_strategy_id=self.research_strategy_id,
                          execution_mechanism_id=self.execution_mechanism_id)
        return result


DEFAULT_CONFIG = PromptConfig()


def validate_config(config: PromptConfig | Mapping[str, Any]) -> PromptConfig:
    """Validate an existing config or construct one from a mapping."""

    if isinstance(config, PromptConfig):
        return config
    if not isinstance(config, Mapping):
        raise PromptConfigError("config must be PromptConfig or a mapping")
    allowed = {item.name for item in fields(PromptConfig)}
    unknown = set(config) - allowed
    if unknown:
        raise PromptConfigError(f"config contains unsupported fields: {sorted(unknown)}")
    return PromptConfig(**dict(config))


def validate_limits(prompt: str, output: str, config: PromptConfig | Mapping[str, Any] = DEFAULT_CONFIG) -> None:
    """Validate both serialized text values against a prompt configuration."""

    validate_config(config).validate_limits(prompt, output)


def serialize_config(config: PromptConfig | Mapping[str, Any] = DEFAULT_CONFIG) -> str:
    """Return canonical JSON for deterministic config replay/auditing."""

    return json.dumps(validate_config(config).to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def deserialize_config(value: str | bytes) -> PromptConfig:
    if not isinstance(value, (str, bytes)):
        raise PromptConfigError("serialized config must be text")
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError) as exc:
        raise PromptConfigError("serialized config is not valid JSON") from exc
    return validate_config(parsed)


__all__ = [
    "ALLOWED_FIX_SELECTION_POLICIES",
    "ALLOWED_FORMATS",
    "ALLOWED_MODES",
    "ALLOWED_OBJECTIVES",
    "ALLOWED_READINESS",
    "ALLOWED_STRATEGIES",
    "COMMAND_GENERATION_READINESS",
    "CONTROL_NAMES",
    "DEFAULT_CONFIG",
    "DEFAULT_OBJECTIVE",
    "DEFAULT_READINESS",
    "DEFAULT_SOURCE_REQUIREMENTS",
    "DEFAULT_UNSPECIFIED_CONTROLS",
    "INFORMATION_REQUIRED_RESPONSE_SCHEMA",
    "MAX_OUTPUT_CHARS",
    "MAX_PROMPT_CHARS",
    "MIN_OUTPUT_CHARS",
    "MIN_PROMPT_CHARS",
    "Objective",
    "PROMPT_CONFIG_VERSION",
    "PROVENANCE_FIELDS",
    "PromptObjective",
    "PromptConfig",
    "PromptConfigError",
    "PromptReadiness",
    "Readiness",
    "READY_COMMAND_GENERATION_RESPONSE_SCHEMA",
    "UNSPECIFIED",
    "UNSPECIFIED_CONTROL",
    "deserialize_config",
    "response_schema_for",
    "serialize_config",
    "validate_config",
    "validate_limits",
]
