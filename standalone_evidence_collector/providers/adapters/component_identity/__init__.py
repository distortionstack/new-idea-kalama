"""Component identity adapter/provider exports."""

from .adapter import (
    ComponentFieldConflictError,
    ComponentIdentity,
    ComponentIdentityAdaptation,
    ComponentIdentityAdapter,
    ComponentIdentityError,
    DuplicateIdentityMaterialError,
    InvalidPurlError,
    OriginAttemptMismatchError,
    SUPPORTED_PREDICATES,
    UnsupportedPredicateError,
    _deterministic_uuid,
    records_from_inputs,
)
from .provider import (
    COMPONENT_IDENTITY_PROVIDER,
    COMPONENT_IDENTITY_PROVIDER_SPEC,
    ComponentIdentityProvider,
    PROVIDER_ID,
    PROVIDER_SPEC,
    PROVIDER_VERSION,
)

__all__ = [
    "COMPONENT_IDENTITY_PROVIDER",
    "COMPONENT_IDENTITY_PROVIDER_SPEC",
    "ComponentFieldConflictError",
    "ComponentIdentity",
    "ComponentIdentityAdaptation",
    "ComponentIdentityAdapter",
    "ComponentIdentityError",
    "ComponentIdentityProvider",
    "DuplicateIdentityMaterialError",
    "InvalidPurlError",
    "OriginAttemptMismatchError",
    "PROVIDER_ID",
    "PROVIDER_SPEC",
    "PROVIDER_VERSION",
    "SUPPORTED_PREDICATES",
    "UnsupportedPredicateError",
    "records_from_inputs",
]
