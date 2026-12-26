"""Read-only Trivy image identity binding provider."""

from .adapter import (
    AmbiguousImageBindingError,
    ConflictingImageDigestError,
    ImageBindingAdapter,
    ImageBindingError,
    InputSequenceLimitError,
    LOCAL_IMAGE_ID,
    MalformedProvenanceError,
    REGISTRY_INDEX_DIGEST,
    REGISTRY_MANIFEST_DIGEST,
    UnknownTargetError,
    TRIVY_ARTIFACT_ID,
)
from .provider import (
    IMAGE_BINDING_PROVIDER_ID,
    IMAGE_BINDING_PROVIDER_VERSION,
    ImageBindingProvider,
    TrivyImageBindingProvider,
    image_binding_specification,
)

__all__ = [
    "AmbiguousImageBindingError",
    "ConflictingImageDigestError",
    "IMAGE_BINDING_PROVIDER_ID",
    "IMAGE_BINDING_PROVIDER_VERSION",
    "ImageBindingAdapter",
    "ImageBindingError",
    "ImageBindingProvider",
    "InputSequenceLimitError",
    "LOCAL_IMAGE_ID",
    "MalformedProvenanceError",
    "REGISTRY_INDEX_DIGEST",
    "REGISTRY_MANIFEST_DIGEST",
    "TrivyImageBindingProvider",
    "UnknownTargetError",
    "TRIVY_ARTIFACT_ID",
    "image_binding_specification",
]
