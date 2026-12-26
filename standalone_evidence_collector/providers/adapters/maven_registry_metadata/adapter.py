"""Compatibility entry point for the Maven registry metadata adapter."""

from .provider import MavenRegistryMetadataInputError, MavenRegistryMetadataProvider

MavenRegistryMetadataAdapter = MavenRegistryMetadataProvider

__all__ = [
    "MavenRegistryMetadataAdapter",
    "MavenRegistryMetadataInputError",
    "MavenRegistryMetadataProvider",
]

