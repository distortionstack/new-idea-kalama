"""Deterministic lookup for explicitly requested strategy templates."""

from __future__ import annotations

from types import MappingProxyType

from .artifact_replacement import ARTIFACT_REPLACEMENT_TEMPLATE
from .base import APPROVED_STRATEGIES, StrategyTemplate
from .base_image_change import BASE_IMAGE_CHANGE_TEMPLATE
from .dependency_change import DEPENDENCY_CHANGE_TEMPLATE
from .package_change import PACKAGE_CHANGE_TEMPLATE


STRATEGY_TEMPLATES = MappingProxyType(
    {
        "PACKAGE_CHANGE": PACKAGE_CHANGE_TEMPLATE,
        "DEPENDENCY_CHANGE": DEPENDENCY_CHANGE_TEMPLATE,
        "ARTIFACT_REPLACEMENT": ARTIFACT_REPLACEMENT_TEMPLATE,
        "BASE_IMAGE_CHANGE": BASE_IMAGE_CHANGE_TEMPLATE,
    }
)


def template_for_strategy(strategy: str) -> StrategyTemplate:
    """Return only the explicitly requested strategy template."""

    if not isinstance(strategy, str) or not strategy:
        raise ValueError("strategy must be a non-empty string")
    try:
        return STRATEGY_TEMPLATES[strategy]
    except KeyError as exc:
        raise ValueError(f"unsupported strategy: {strategy}") from exc


def available_strategies() -> tuple[str, ...]:
    return APPROVED_STRATEGIES


__all__ = ["STRATEGY_TEMPLATES", "available_strategies", "template_for_strategy"]
