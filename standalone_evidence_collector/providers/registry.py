"""Explicit provider registry; no import paths, entry points, or plugins."""

from __future__ import annotations

from typing import Iterable

from .models import ProviderSpec, ProviderWorkPackage


class ProviderRegistryError(LookupError):
    """Base registry error."""


class UnknownProviderError(ProviderRegistryError):
    """The requested provider is not in the static registry."""


class DuplicateProviderError(ProviderRegistryError, ValueError):
    """Two explicit specifications use the same provider id."""


class StaticProviderRegistry:
    def __init__(self, specifications: Iterable[ProviderSpec] = ()) -> None:
        items = tuple(specifications)
        if any(not isinstance(item, ProviderSpec) for item in items):
            raise TypeError("registry specifications must be ProviderSpec instances")
        by_id: dict[str, ProviderSpec] = {}
        for specification in items:
            if specification.provider_id in by_id:
                raise DuplicateProviderError(specification.provider_id)
            by_id[specification.provider_id] = specification
        self._specifications = dict(sorted(by_id.items()))

    def get(self, provider_id: str) -> ProviderSpec:
        try:
            return self._specifications[provider_id]
        except KeyError as exc:
            raise UnknownProviderError(provider_id) from exc

    def require_work_package(self, work_package: ProviderWorkPackage) -> ProviderSpec:
        specification = self.get(work_package.provider_id)
        if not set(work_package.requested_predicates) <= set(specification.supported_predicates):
            unsupported = sorted(set(work_package.requested_predicates) - set(specification.supported_predicates))
            raise ValueError(f"provider does not support requested predicates: {unsupported}")
        if not work_package.allowed_operations <= specification.allowed_operations:
            raise ValueError("work package requests undeclared provider operations")
        if work_package.timeout_seconds > specification.timeout_seconds:
            raise ValueError("work package timeout exceeds provider timeout")
        if work_package.retry_policy.max_attempts > specification.retry_policy.max_attempts:
            raise ValueError("work package retry policy exceeds provider retry policy")
        return specification

    def specifications(self) -> tuple[ProviderSpec, ...]:
        return tuple(self._specifications.values())

    def capabilities(self) -> tuple[str, ...]:
        return tuple(sorted({capability for item in self.specifications() for capability in item.capabilities}))

    def capability_prerequisites(self) -> tuple[dict[str, str], ...]:
        return tuple({"kind": "capability", "capability": item} for item in self.capabilities())


ProviderRegistry = StaticProviderRegistry


__all__ = [
    "DuplicateProviderError",
    "ProviderRegistry",
    "ProviderRegistryError",
    "StaticProviderRegistry",
    "UnknownProviderError",
]
