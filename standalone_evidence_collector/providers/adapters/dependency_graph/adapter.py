"""Compatibility entry point for the dependency graph adapter."""

from .provider import (
    DependencyGraphAdapter,
    DependencyGraphInputError,
    collect_dependency_graph,
)

__all__ = [
    "DependencyGraphAdapter",
    "DependencyGraphInputError",
    "collect_dependency_graph",
]

