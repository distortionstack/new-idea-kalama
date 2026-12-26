"""Validated, file-backed remediation strategy contract data."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


CONFIG_PATH = Path(__file__).with_name("strategy_contracts.json")
_DATA = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
if _DATA.get("version") != "1" or not isinstance(_DATA.get("strategies"), dict):
    raise ValueError("invalid strategy contract configuration")

STRATEGIES: dict[str, dict[str, Any]] = _DATA["strategies"]
ECOSYSTEM_CONTEXTS: dict[str, list[str]] = _DATA["ecosystems"]
UNIVERSAL_VALIDATION_CONFIG: dict[str, Any] = _DATA["universal_validation"]
if any(not isinstance(name, str) or not isinstance(value, dict) for name, value in STRATEGIES.items()):
    raise ValueError("invalid strategy contract entry")

