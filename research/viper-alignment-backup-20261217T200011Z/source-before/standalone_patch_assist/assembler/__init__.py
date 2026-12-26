"""EvidenceBundle to PATCH_PROMPT_INPUT assembly."""

from .core import (
    APPROVED_STRATEGIES,
    INPUT_GROUPS,
    PatchInputAssembler,
    assemble_patch_prompt_input,
)

__all__ = [
    "APPROVED_STRATEGIES",
    "INPUT_GROUPS",
    "PatchInputAssembler",
    "assemble_patch_prompt_input",
]
