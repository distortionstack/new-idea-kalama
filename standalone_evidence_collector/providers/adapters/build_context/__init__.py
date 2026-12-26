"""Read-only build-context provider exports."""

from .adapter import (
    BUILD_CONTEXT_PROVIDER_ID,
    BUILD_CONTEXT_PROVIDER_VERSION,
    BUILD_CONTEXT_SUPPORTED_PREDICATES,
    BuildContextAdaptation,
    BuildContextAdapter,
    BuildContextValidationError,
    SUPPORTED_PREDICATES,
)
from .provider import (
    BUILD_CONTEXT_PROVIDER,
    BUILD_CONTEXT_PROVIDER_SPEC,
    BUILD_CONTEXT_SPEC,
    BuildContextProvider,
    PROVIDER_SPEC,
    build_context_provider,
    build_context_specification,
    create_provider_spec,
)

__all__ = [
    "BUILD_CONTEXT_PROVIDER",
    "BUILD_CONTEXT_PROVIDER_ID",
    "BUILD_CONTEXT_PROVIDER_SPEC",
    "BUILD_CONTEXT_PROVIDER_VERSION",
    "BUILD_CONTEXT_SUPPORTED_PREDICATES",
    "BUILD_CONTEXT_SPEC",
    "BuildContextAdaptation",
    "BuildContextAdapter",
    "BuildContextProvider",
    "BuildContextValidationError",
    "PROVIDER_SPEC",
    "SUPPORTED_PREDICATES",
    "build_context_provider",
    "build_context_specification",
    "create_provider_spec",
]

