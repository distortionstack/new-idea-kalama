"""Bounded, read-only advisory lookup provider."""

from .provider import (
    ADVISORY_LOOKUP_PROVIDER_ID,
    ADVISORY_LOOKUP_PROVIDER_VERSION,
    ADVISORY_LOOKUP_SPEC,
    AdvisoryLookupInputError,
    AdvisoryLookupProvider,
    advisory_lookup_specification,
    collect_advisories,
)

__all__ = [
    "ADVISORY_LOOKUP_PROVIDER_ID",
    "ADVISORY_LOOKUP_PROVIDER_VERSION",
    "ADVISORY_LOOKUP_SPEC",
    "AdvisoryLookupInputError",
    "AdvisoryLookupProvider",
    "advisory_lookup_specification",
    "collect_advisories",
]

