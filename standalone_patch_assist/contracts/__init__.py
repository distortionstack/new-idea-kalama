"""Versioned PATCH_PROMPT_INPUT contracts."""

from pathlib import Path


CONTRACT_ROOT = Path(__file__).with_name("v1")
PATCH_PROMPT_INPUT_SCHEMA = CONTRACT_ROOT / "patch-prompt-input.schema.json"

__all__ = ["CONTRACT_ROOT", "PATCH_PROMPT_INPUT_SCHEMA"]
