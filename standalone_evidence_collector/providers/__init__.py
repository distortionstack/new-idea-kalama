"""Shared static provider infrastructure for the Evidence Collector."""

from .context import (
    OperationNotAllowedError,
    ProviderBoundaryError,
    ProviderContext,
    ResourceLimitExceededError,
)
from .models import (
    ObservationBatch,
    PROVIDER_KINDS,
    PREREQUISITE_KINDS,
    Provider,
    ProviderResult,
    ProviderSpec,
    ProviderWorkPackage,
    READ_ONLY_OPERATIONS,
    ResourceLimits,
    RESOURCE_TYPES,
    RetryPolicy,
)
from .normalization import (
    PartialPublicationError,
    ProviderOutputError,
    ResultLinkageError,
    normalize_observation,
    normalize_provider_result,
    run_provider,
)
from .registry import (
    DuplicateProviderError,
    ProviderRegistry,
    ProviderRegistryError,
    StaticProviderRegistry,
    UnknownProviderError,
)

__all__ = [
    "DuplicateProviderError",
    "ObservationBatch",
    "OperationNotAllowedError",
    "PartialPublicationError",
    "PROVIDER_KINDS",
    "PREREQUISITE_KINDS",
    "Provider",
    "ProviderBoundaryError",
    "ProviderContext",
    "ProviderOutputError",
    "ProviderRegistry",
    "ProviderRegistryError",
    "ProviderResult",
    "ProviderSpec",
    "ProviderWorkPackage",
    "READ_ONLY_OPERATIONS",
    "ResourceLimitExceededError",
    "ResourceLimits",
    "RESOURCE_TYPES",
    "ResultLinkageError",
    "RetryPolicy",
    "StaticProviderRegistry",
    "UnknownProviderError",
    "normalize_observation",
    "normalize_provider_result",
    "run_provider",
]
