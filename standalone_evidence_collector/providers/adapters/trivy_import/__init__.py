"""Bounded, read-only import of fixture Trivy JSON reports."""

from .adapter import (
    PROVIDER_ID,
    PROVIDER_VERSION,
    SUPPORTED_PREDICATES,
    TrivyImportAdapter,
    TrivyImportProvider,
    create_provider_spec,
    provider_spec,
    trivy_import_specification,
)

__all__ = [
    "PROVIDER_ID",
    "PROVIDER_VERSION",
    "SUPPORTED_PREDICATES",
    "TrivyImportAdapter",
    "TrivyImportProvider",
    "create_provider_spec",
    "provider_spec",
    "trivy_import_specification",
]
