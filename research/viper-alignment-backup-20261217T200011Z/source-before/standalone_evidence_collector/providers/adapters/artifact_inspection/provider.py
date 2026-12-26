"""Provider exports for supplied artifact inspection."""

from .adapter import (
    ARTIFACT_INSPECTION_SPEC,
    PROVIDER_ID,
    PROVIDER_VERSION,
    SUPPORTED_PREDICATES,
    ArtifactInspection,
    ArtifactInspectionAdapter,
    ArtifactInspectionError,
    ArtifactInspectionProvider,
    artifact_inspection_specification,
    create_provider_spec,
    provider_spec,
)

ARTIFACT_INSPECTION_PROVIDER_ID = PROVIDER_ID
ARTIFACT_INSPECTION_PROVIDER_VERSION = PROVIDER_VERSION
__all__ = [
    "ARTIFACT_INSPECTION_PROVIDER_ID",
    "ARTIFACT_INSPECTION_PROVIDER_VERSION",
    "ARTIFACT_INSPECTION_SPEC",
    "SUPPORTED_PREDICATES",
    "ArtifactInspection",
    "ArtifactInspectionAdapter",
    "ArtifactInspectionError",
    "ArtifactInspectionProvider",
    "artifact_inspection_specification",
    "create_provider_spec",
    "provider_spec",
]

