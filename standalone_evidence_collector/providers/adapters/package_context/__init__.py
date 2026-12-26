"""Read-only package-context provider adapter."""

from .provider import (
    PACKAGE_CONTEXT_PROVIDER_ID,
    PACKAGE_CONTEXT_PROVIDER_VERSION,
    PACKAGE_CONTEXT_SPEC,
    PACKAGE_CONTEXT_SUPPORTED_PREDICATES,
    PackageContextAdapter,
    PackageContextProvider,
    PackageContextValidationError,
    package_context_provider,
)

__all__ = [
    "PACKAGE_CONTEXT_PROVIDER_ID",
    "PACKAGE_CONTEXT_PROVIDER_VERSION",
    "PACKAGE_CONTEXT_SPEC",
    "PACKAGE_CONTEXT_SUPPORTED_PREDICATES",
    "PackageContextAdapter",
    "PackageContextProvider",
    "PackageContextValidationError",
    "package_context_provider",
]
