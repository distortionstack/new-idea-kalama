"""Deterministic strategy template primitives for human-reviewed scripts."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Iterable, Mapping


APPROVED_STRATEGIES = (
    "PACKAGE_CHANGE",
    "DEPENDENCY_CHANGE",
    "ARTIFACT_REPLACEMENT",
    "BASE_IMAGE_CHANGE",
)

PATCH_COMMAND_GENERATION = "PATCH_COMMAND_GENERATION"
# ``PATCH_GENERATION`` is the existing composer mode.  Keep accepting it while
# giving the template objective a name that makes its command requirement clear.
PATCH_GENERATION = "PATCH_GENERATION"
INFORMATION_REQUIRED = "INFORMATION_REQUIRED"
CANDIDATE_ANALYSIS = "CANDIDATE_ANALYSIS"
PATCH_PROPOSAL = "PATCH_PROPOSAL"
OBJECTIVE_ALIASES = {PATCH_GENERATION: PATCH_COMMAND_GENERATION}
SUPPORTED_OBJECTIVES = (
    CANDIDATE_ANALYSIS,
    PATCH_PROPOSAL,
    PATCH_COMMAND_GENERATION,
    INFORMATION_REQUIRED,
)
FIX_SELECTION_POLICIES = (
    "MINIMUM_FIXED",
    "LATEST_IN_BRANCH",
    "LATEST_STABLE",
    "MAXIMUM_COMPATIBILITY",
    "MINIMUM_CHANGE",
)

COMMON_INSTRUCTIONS = (
    "Treat Evidence Collector output as evidence, not proof of remediation success.",
    "Keep factual evidence, unknowns, controls, and manual review separate.",
    "Preserve UNKNOWN, CONFLICTING, and missing evidence instead of filling gaps.",
    "The Collector does not choose a strategy or approve a fix; within the requested strategy, analyze the evidence and recommend or select a candidate without inventing unsupported facts or silently overriding user controls.",
    "For PATCH_COMMAND_GENERATION, analyze the evidence, recommend and select a candidate, and generate one complete executable remediation script for the selected vulnerability and target.",
    "The script and supporting commands are proposals for human review only; never execute or approve them, and never use an LLM result as confirmation.",
)


class TemplateCompatibilityError(ValueError):
    """The supplied context is incompatible with an explicitly requested template."""


@dataclass(frozen=True)
class StrategyTemplate:
    """An immutable description of one explicitly requested remediation strategy."""

    strategy: str
    summary: str
    factual_evidence: tuple[str, ...]
    unknowns: tuple[str, ...]
    component_origin: tuple[str, ...]
    fix_source: tuple[str, ...]
    fix_selection_policy: tuple[str, ...]
    ecosystem_context: tuple[str, ...]
    supporting_patch_actions: tuple[str, ...]
    compatibility_constraints: tuple[str, ...]
    manual_review: tuple[str, ...]
    strategy_instructions: tuple[str, ...]
    compatible_origins: tuple[str, ...] = ()
    compatible_ecosystems: tuple[str, ...] = ()
    required_context_keys: tuple[str, ...] = ()
    required_fields: tuple[str, ...] = ()
    optional_fields: tuple[str, ...] = ()
    command_requirements: tuple[str, ...] = ()
    information_requirements: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.strategy not in APPROVED_STRATEGIES:
            raise ValueError(f"unsupported strategy: {self.strategy}")
        if not isinstance(self.summary, str) or not self.summary.strip():
            raise ValueError("summary must be a non-empty string")
        for name in (
            "factual_evidence",
            "unknowns",
            "component_origin",
            "fix_source",
            "fix_selection_policy",
            "ecosystem_context",
            "supporting_patch_actions",
            "compatibility_constraints",
            "manual_review",
            "strategy_instructions",
        ):
            value = getattr(self, name)
            if not value or any(not isinstance(item, str) or not item.strip() for item in value):
                raise ValueError(f"{name} must contain non-empty strings")
        for name in (
            "required_context_keys",
            "required_fields",
            "optional_fields",
            "command_requirements",
            "information_requirements",
        ):
            value = getattr(self, name)
            if value and any(not isinstance(item, str) or not item.strip() for item in value):
                raise ValueError(f"{name} must contain non-empty strings")
        if set(self.required_fields) & set(self.optional_fields):
            raise ValueError("required_fields and optional_fields must not overlap")

    @property
    def strategy_requirements(self) -> Mapping[str, tuple[str, ...]]:
        """Return the stable required/optional field contract for this strategy."""

        return MappingProxyType(
            {"required_fields": self.required_fields, "optional_fields": self.optional_fields}
        )

    @property
    def instructions(self) -> tuple[str, ...]:
        return COMMON_INSTRUCTIONS + self.strategy_instructions

    @property
    def controls(self) -> Mapping[str, tuple[str, ...]]:
        """Return the fixed control categories without mixing them into evidence."""

        return MappingProxyType(
            {
                "FIX_STRATEGY": (self.strategy,),
                "COMPONENT_ORIGIN": self.component_origin,
                "FIX_SOURCE": self.fix_source,
                "FIX_SELECTION_POLICY": self.fix_selection_policy,
            }
        )

    def to_dict(self) -> dict[str, Any]:
        """Return deterministic JSON-shaped data for a downstream formatter."""

        return {
            "strategy": self.strategy,
            "FIX_STRATEGY": self.strategy,
            "summary": self.summary,
            "factual_evidence": list(self.factual_evidence),
            "unknowns": list(self.unknowns),
            "controls": {name: list(values) for name, values in self.controls.items()},
            "manual_review": list(self.manual_review),
            "shared_instructions": list(COMMON_INSTRUCTIONS),
            "strategy_instructions": list(self.strategy_instructions),
            "instructions": list(self.instructions),
            # Keep the contract control names available to callers that consume
            # the frozen PATCH_PROMPT_INPUT vocabulary directly.
            "COMPONENT_ORIGIN": list(self.component_origin),
            "FIX_SOURCE": list(self.fix_source),
            "FIX_SELECTION_POLICY": list(self.fix_selection_policy),
            "ecosystem_context": list(self.ecosystem_context),
            "supporting_patch_actions": list(self.supporting_patch_actions),
            "compatibility_constraints": list(self.compatibility_constraints),
            "strategy_requirements": {
                "required_fields": list(self.required_fields),
                "optional_fields": list(self.optional_fields),
            },
            "objective_requirements": {
                PATCH_COMMAND_GENERATION: {
                    "commands_required_for_human_review": True,
                    "execute": False,
                    "approve": False,
                },
                CANDIDATE_ANALYSIS: {
                    "commands_required_for_human_review": False,
                    "execute": False,
                    "approve": False,
                },
                PATCH_PROPOSAL: {
                    "commands_required_for_human_review": False,
                    "execute": False,
                    "approve": False,
                },
                INFORMATION_REQUIRED: {
                    "request_missing_information": True,
                    "commands_required_for_human_review": False,
                    "execute": False,
                    "approve": False,
                },
            },
        }

    def render_instructions(
        self,
        objective: str = PATCH_COMMAND_GENERATION,
        context: Mapping[str, Any] | None = None,
        missing_information: Iterable[str] | None = None,
        mode: str | None = None,
    ) -> tuple[str, ...]:
        """Render strategy instructions for a specific proposal objective.

        Rendering never creates values for missing context.  It only changes
        the requested output contract and names the gaps that must be supplied.
        """

        objective = _normalize_objective(objective)
        render_mode = _normalize_objective(mode) if mode is not None else objective
        context = {} if context is None else context
        if not isinstance(context, Mapping):
            raise TypeError("context must be a mapping")

        compatibility_issues = _compatibility_issues(
            self, context, include_required_context=False
        )
        hard_issues = [
            issue for issue in compatibility_issues if not issue.startswith("missing context:")
        ]
        if hard_issues:
            raise TemplateCompatibilityError("; ".join(hard_issues))

        missing = _missing_requirements(self, context)
        if missing_information is not None:
            if isinstance(missing_information, (str, bytes)):
                raise TypeError("missing_information must be an iterable of strings")
            supplied_missing = tuple(missing_information)
            if any(not isinstance(item, str) or not item.strip() for item in supplied_missing):
                raise ValueError("missing_information must contain non-empty strings")
            missing = list(dict.fromkeys((*missing, *supplied_missing)))
        rendered = [
            f"Objective: {objective}.",
            f"FIX_STRATEGY: {self.strategy}.",
            "COMPONENT_ORIGIN: " + " ".join(self.component_origin),
            "FIX_SOURCE: " + " ".join(self.fix_source),
            "FIX_SELECTION_POLICY: " + " ".join(self.fix_selection_policy),
            "Ecosystem context: " + " ".join(self.ecosystem_context),
            "Supporting patch actions: " + " ".join(self.supporting_patch_actions),
            "Compatibility and validation: " + " ".join(self.compatibility_constraints),
            "Strategy requirements: " + ", ".join(self.required_fields),
        ]
        if self.optional_fields:
            rendered.append("Optional context: " + ", ".join(self.optional_fields))

        if render_mode == PATCH_COMMAND_GENERATION:
            rendered.extend(
                (
                    "PATCH_COMMAND_GENERATION: a complete executable remediation script is required for human review.",
                    "Return the script as remediation_script, identify its script_language, and include ordered supporting commands when they clarify the execution context.",
                    "For every command, state its purpose, scope, prerequisites, expected evidence, and rollback; never execute or approve it.",
                    "Execution-stage verification is not a prerequisite to drafting the script; include post-change validation as script steps or validation commands when applicable.",
                    *self.command_requirements,
                )
            )
            if missing:
                rendered.append(
                    "Missing information must be requested before a concrete command is proposed: "
                    + ", ".join(missing)
                    + "."
                )
        elif render_mode == INFORMATION_REQUIRED:
            rendered.extend(
                (
                    "INFORMATION_REQUIRED must request missing information instead of filling gaps or proposing a concrete command.",
                    *self.information_requirements,
                    "Request missing information for: " + ", ".join(missing or ("unresolved evidence",)) + ".",
                )
            )
        elif objective == CANDIDATE_ANALYSIS:
            rendered.extend(
                (
                    "CANDIDATE_ANALYSIS compares evidence-backed candidates and constraints without selecting or approving a fix.",
                    "Commands are not required for candidate analysis; preserve unresolved candidates and request missing evidence.",
                )
            )
            if missing:
                rendered.append("Unresolved requirements: " + ", ".join(missing) + ".")
        else:
            rendered.extend(
                (
                    "PATCH_PROPOSAL describes an evidence-backed remediation proposal for human review without granting execution or approval authority.",
                    "Commands are not required for a patch proposal; include them only when the separate PATCH_COMMAND_GENERATION objective is requested.",
                )
            )
            if missing:
                rendered.append("Unresolved requirements: " + ", ".join(missing) + ".")
        return tuple(rendered)

    def render(
        self,
        objective: str = PATCH_COMMAND_GENERATION,
        context: Mapping[str, Any] | None = None,
        missing_information: Iterable[str] | None = None,
        mode: str | None = None,
    ) -> str:
        """Return a deterministic, objective-specific instruction block."""

        return "\n".join(self.render_instructions(objective, context, missing_information, mode))


def validate_compatibility(
    template: StrategyTemplate,
    context: Mapping[str, Any],
    *,
    objective: str | None = None,
) -> None:
    """Validate an explicitly supplied template without inferring a strategy."""

    if not isinstance(template, StrategyTemplate):
        raise TypeError("template must be a StrategyTemplate")
    if not isinstance(context, Mapping):
        raise TypeError("context must be a mapping")

    issues = _compatibility_issues(template, context, include_required_context=True)
    if objective is not None:
        objective = _normalize_objective(objective)
        if objective == PATCH_COMMAND_GENERATION:
            if _required_fields_present(template, context):
                issues = [
                    issue for issue in issues
                    if issue not in {f"missing context: {key}" for key in template.required_context_keys}
                ]
            issues.extend(
                f"missing context: {field}"
                for field in template.required_fields
                if not _context_has(context, field)
            )

    if issues:
        raise TemplateCompatibilityError("; ".join(issues))


def make_template(**values: Any) -> StrategyTemplate:
    return StrategyTemplate(**values)


def _normalize_objective(objective: str) -> str:
    if not isinstance(objective, str) or not objective.strip():
        raise ValueError("objective must be a non-empty string")
    normalized = OBJECTIVE_ALIASES.get(objective, objective)
    if normalized not in SUPPORTED_OBJECTIVES:
        raise ValueError(f"unsupported objective: {objective}")
    return normalized


def _has_value(value: Any) -> bool:
    return value is not None and value != "" and value != [] and value != {} and value != ()


def _lookup(mapping: Mapping[str, Any], path: str) -> Any:
    if path in mapping:
        return mapping[path]
    current: Any = mapping
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def _context_has(context: Mapping[str, Any], field: str) -> bool:
    direct_aliases = {
        "vulnerability.fixed_versions": ("vulnerability.fixed_version",),
        "component.installed_version": ("component.version",),
    }
    candidates = (field,) + direct_aliases.get(field, ())
    for candidate in candidates:
        value = _lookup(context, candidate)
        if _has_value(value):
            return True

    group, _, name = field.partition(".")
    group_names = (group, f"{group}_information")
    for root_name in ("collected_facts", "groups"):
        root = context.get(root_name)
        if not isinstance(root, Mapping):
            continue
        for group_name in group_names:
            group_value = root.get(group_name)
            if not isinstance(group_value, Mapping):
                continue
            data = group_value.get("data", group_value)
            if isinstance(data, Mapping) and _has_value(data.get(name)):
                return True
    return False


def _missing_requirements(template: StrategyTemplate, context: Mapping[str, Any]) -> list[str]:
    fields = list(template.required_fields)
    if not _required_fields_present(template, context):
        fields = list(template.required_context_keys) + fields
    return list(dict.fromkeys(field for field in fields if not _context_has(context, field)))


def _required_fields_present(template: StrategyTemplate, context: Mapping[str, Any]) -> bool:
    return bool(template.required_fields) and all(
        _context_has(context, field) for field in template.required_fields
    )


def _control_value(context: Mapping[str, Any], *names: str) -> Any:
    for name in names:
        value = _lookup(context, name)
        if isinstance(value, Mapping) and "value" in value:
            value = value["value"]
        if _has_value(value):
            return value
    return None


def _compatibility_issues(
    template: StrategyTemplate,
    context: Mapping[str, Any],
    *,
    include_required_context: bool,
) -> list[str]:
    issues = []
    if include_required_context:
        issues.extend(
            f"missing context: {key}"
            for key in template.required_context_keys
            if not _context_has(context, key)
        )

    origin = _control_value(context, "component_origin", "COMPONENT_ORIGIN")
    if origin and template.compatible_origins and origin not in template.compatible_origins:
        issues.append(f"component_origin {origin!r} is incompatible with {template.strategy}")

    ecosystem = _control_value(context, "ecosystem", "ecosystem_context")
    if ecosystem and template.compatible_ecosystems:
        ecosystems = ecosystem if isinstance(ecosystem, (list, tuple, set)) else (ecosystem,)
        if not any(value in template.compatible_ecosystems for value in ecosystems):
            issues.append(f"ecosystem {ecosystem!r} is incompatible with {template.strategy}")

    declared_strategy = _control_value(context, "strategy", "FIX_STRATEGY", "fix_strategy")
    if declared_strategy and declared_strategy != template.strategy:
        issues.append(f"context strategy {declared_strategy!r} does not match {template.strategy}")

    policy = _control_value(context, "fix_selection_policy", "FIX_SELECTION_POLICY")
    if policy and policy not in FIX_SELECTION_POLICIES:
        issues.append(f"unsupported FIX_SELECTION_POLICY: {policy}")
    return issues


__all__ = [
    "APPROVED_STRATEGIES",
    "CANDIDATE_ANALYSIS",
    "COMMON_INSTRUCTIONS",
    "FIX_SELECTION_POLICIES",
    "INFORMATION_REQUIRED",
    "OBJECTIVE_ALIASES",
    "PATCH_COMMAND_GENERATION",
    "PATCH_GENERATION",
    "PATCH_PROPOSAL",
    "StrategyTemplate",
    "SUPPORTED_OBJECTIVES",
    "TemplateCompatibilityError",
    "make_template",
    "validate_compatibility",
]
