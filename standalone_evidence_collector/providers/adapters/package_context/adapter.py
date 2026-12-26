"""Compatibility import for the package-context adapter boundary."""

from .provider import PackageContextProvider, PackageContextValidationError, package_context_provider

PackageContextAdapter = PackageContextProvider

__all__ = [
    "PackageContextAdapter",
    "PackageContextProvider",
    "PackageContextValidationError",
    "package_context_provider",
]
