"""Proposal-only strategy templates for the standalone patch assistant."""

from .artifact_replacement import ARTIFACT_REPLACEMENT_TEMPLATE
from .base import (
    APPROVED_STRATEGIES,
    CANDIDATE_ANALYSIS,
    COMMON_INSTRUCTIONS,
    FIX_SELECTION_POLICIES,
    INFORMATION_REQUIRED,
    PATCH_COMMAND_GENERATION,
    PATCH_PROPOSAL,
    StrategyTemplate,
    SUPPORTED_OBJECTIVES,
    TemplateCompatibilityError,
    validate_compatibility,
)
from .base_image_change import BASE_IMAGE_CHANGE_TEMPLATE
from .dependency_change import DEPENDENCY_CHANGE_TEMPLATE
from .library import STRATEGY_TEMPLATES, available_strategies, template_for_strategy
from .package_change import PACKAGE_CHANGE_TEMPLATE

__all__ = [
    "APPROVED_STRATEGIES",
    "ARTIFACT_REPLACEMENT_TEMPLATE",
    "BASE_IMAGE_CHANGE_TEMPLATE",
    "CANDIDATE_ANALYSIS",
    "COMMON_INSTRUCTIONS",
    "DEPENDENCY_CHANGE_TEMPLATE",
    "FIX_SELECTION_POLICIES",
    "INFORMATION_REQUIRED",
    "PATCH_COMMAND_GENERATION",
    "PATCH_PROPOSAL",
    "PACKAGE_CHANGE_TEMPLATE",
    "STRATEGY_TEMPLATES",
    "StrategyTemplate",
    "SUPPORTED_OBJECTIVES",
    "TemplateCompatibilityError",
    "available_strategies",
    "template_for_strategy",
    "validate_compatibility",
]
