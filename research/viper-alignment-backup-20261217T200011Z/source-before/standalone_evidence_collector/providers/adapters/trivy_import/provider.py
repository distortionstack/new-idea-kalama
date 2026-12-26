"""Local ProviderSpec factory for the Trivy import adapter."""

from .adapter import (
    PROVIDER_ID as TRIVY_IMPORT_PROVIDER_ID,
    PROVIDER_VERSION as TRIVY_IMPORT_PROVIDER_VERSION,
    SUPPORTED_PREDICATES,
    TrivyImportAdapter,
    TrivyImportProvider,
    create_provider_spec,
    trivy_import_specification,
)

TRIVY_IMPORT_SPECIFICATION = trivy_import_specification

__all__ = [
    "SUPPORTED_PREDICATES",
    "TRIVY_IMPORT_PROVIDER_ID",
    "TRIVY_IMPORT_PROVIDER_VERSION",
    "TRIVY_IMPORT_SPECIFICATION",
    "TrivyImportAdapter",
    "TrivyImportProvider",
    "create_provider_spec",
    "trivy_import_specification",
]
