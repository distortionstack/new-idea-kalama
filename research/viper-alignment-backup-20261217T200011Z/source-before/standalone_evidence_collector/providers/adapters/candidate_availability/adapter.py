"""Compatibility entry point for the candidate availability adapter."""

from .provider import (
    CandidateAvailabilityAdapter,
    CandidateAvailabilityInputError,
    CandidateAvailabilityProvider,
    collect_candidate_availability,
)

__all__ = [
    "CandidateAvailabilityAdapter",
    "CandidateAvailabilityInputError",
    "CandidateAvailabilityProvider",
    "collect_candidate_availability",
]
