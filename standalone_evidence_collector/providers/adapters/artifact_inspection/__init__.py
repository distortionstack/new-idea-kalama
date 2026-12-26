"""Read-only supplied artifact inspection adapter."""

from .provider import (
    ARTIFACT_INSPECTION_PROVIDER_ID,
    ARTIFACT_INSPECTION_PROVIDER_VERSION,
    ARTIFACT_INSPECTION_SPEC,
    SUPPORTED_PREDICATES,
    ArtifactInspection,
    ArtifactInspectionAdapter,
    ArtifactInspectionError,
    ArtifactInspectionProvider,
    artifact_inspection_specification,
    create_provider_spec,
    provider_spec,
)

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

