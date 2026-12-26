"""Validated patch-generation definitions consumed by the existing composer."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
from typing import Any, Mapping

from .assembler.core import (
    APPROVED_STRATEGIES, _PREDICATE_GROUPS, _has_subject_conflict,
    _is_stale, _is_inapplicable, _has_failed_verification, _semantic_value,
)
from .response_contracts import normalize_ecosystem

KINDS = ("FIX_STRATEGY", "CONTEXT", "PROMPT_CONFIG")
STATES = ("missing", "conflicts", "stale", "inapplicable", "unverified")
DEFAULT_MODULES = Path(__file__).parent / "prompt_configs/patch_generation/default.json"


class ModuleError(ValueError):
    """An unsupported or conflicting module configuration."""


def _unique_strings(value: Any, name: str) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item.strip() for item in value):
        raise ModuleError(f"{name} must be a list of nonempty strings")
    if len(value) != len(set(value)):
        raise ModuleError(f"duplicate {name}")
    return value


def load_modules(source: str | Path | Mapping[str, Any]) -> dict[str, Any]:
    """Validate executable settings separately from trusted LLM-facing text."""
    if isinstance(source, Mapping):
        data = deepcopy(dict(source))
    else:
        try:
            path = Path(source)
            if path.stat().st_size > 256_000:
                raise ModuleError("module configuration exceeds 256000 bytes")
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ModuleError(f"cannot read module configuration: {exc}") from exc
    if not isinstance(data, dict) or set(data) != {"version", "modules"} or data["version"] != "1":
        raise ModuleError("unsupported module configuration version or fields")
    if not isinstance(data["modules"], list) or len(data["modules"]) != 3:
        raise ModuleError("exactly three modules required")
    seen = set()
    for module in data["modules"]:
        if not isinstance(module, dict) or set(module) != {"kind", "id", "version", "system", "llm"}:
            raise ModuleError("unsupported module fields")
        if not all(isinstance(module[key], str) and module[key].strip() for key in ("kind", "id", "version", "llm")):
            raise ModuleError("module identity and LLM instructions must be nonempty strings")
        kind = module["kind"]
        if kind not in KINDS or kind in seen:
            raise ModuleError("unsupported or duplicate module kind")
        seen.add(kind)
        system = module["system"]
        if not isinstance(system, dict):
            raise ModuleError("module system configuration must be an object")
        if kind == "PROMPT_CONFIG":
            if set(system) != {"config"} or not isinstance(system["config"], dict):
                raise ModuleError("PROMPT_CONFIG requires config")
            for key, value in system["config"].items():
                maximum = {"max_prompt_chars": 64000, "max_output_chars": 16000}.get(key)
                if maximum is None or type(value) is not int or not 1 <= value <= maximum:
                    raise ModuleError("unsupported prompt configuration setting or limit")
            continue
        expected = {"required_predicates", "optional_predicates", "strategies", "ecosystems", "selection", "on_missing", "on_conflict"}
        if kind == "CONTEXT":
            expected.add("planner_providers")
            providers = _unique_strings(system.get("planner_providers"), "planner_providers")
            from standalone_evidence_collector.service.collector import _default_registry

            supported = {spec.provider_id for spec in _default_registry().specifications()}
            if not providers or set(providers) - supported:
                raise ModuleError("unsupported collection provider")
        if set(system) != expected:
            raise ModuleError("unsupported data requirement settings")
        required = _unique_strings(system["required_predicates"], "required predicates")
        optional = _unique_strings(system["optional_predicates"], "optional predicates")
        if (set(required) | set(optional)) - _PREDICATE_GROUPS.keys() or set(required) & set(optional):
            raise ModuleError("unsupported or overlapping predicates")
        strategies = _unique_strings(system["strategies"], "strategies")
        if set(strategies) - set(APPROVED_STRATEGIES):
            raise ModuleError("unsupported strategy applicability")
        _unique_strings(system["ecosystems"], "ecosystems")
        if system["selection"] != "ALL_MATCHING_RECORDS":
            raise ModuleError("unsupported evidence selection")
        if system["on_missing"] != "INFORMATION_REQUIRED" or system["on_conflict"] != "PRESERVE_AND_BLOCK":
            raise ModuleError("module cannot weaken missing or conflicting evidence handling")
    return data


def assess_requirements(view: Mapping[str, Any], modules: Mapping[str, Any], strategy: str) -> dict[str, Any]:
    """Look up module predicates in the assembler's normalized evidence records."""
    modules = load_modules(modules)
    if strategy not in APPROVED_STRATEGIES:
        raise ModuleError("unsupported strategy")
    records = {}
    for group in view["groups"].values():
        for field in group.get("fields", {}).values():
            for record in field.get("records", []):
                records[record["record_id"]] = record
    by_predicate: dict[str, list[dict[str, Any]]] = {}
    for record in records.values():
        by_predicate.setdefault(record["predicate"], []).append(record)
    ecosystems = {
        normalize_ecosystem(_semantic_value(record).get("value") if isinstance(_semantic_value(record), Mapping) else _semantic_value(record))
        for record in by_predicate.get("component.ecosystem", [])
    }
    result = {"required": {name: [] for name in STATES}, "optional": {name: [] for name in STATES}, "selected_record_ids": [], "requests": []}
    for module in modules["modules"]:
        if module["kind"] == "PROMPT_CONFIG":
            continue
        system = module["system"]
        if system["strategies"] and strategy not in system["strategies"]:
            raise ModuleError(f"{module['id']} is incompatible with selected strategy")
        if system["ecosystems"] and not ecosystems.intersection(normalize_ecosystem(value) for value in system["ecosystems"]):
            raise ModuleError(f"{module['id']} has unknown or incompatible ecosystem")
        for level in ("required", "optional"):
            for predicate in system[level + "_predicates"]:
                found = by_predicate.get(predicate, [])
                request = {"module_id": module["id"], "predicate": predicate, "level": level, "record_ids": sorted(record["record_id"] for record in found)}
                result["requests"].append(request)
                result["selected_record_ids"].extend(request["record_ids"])
                assessment = result[level]
                if not found or all(record.get("fact_state") == "UNKNOWN" for record in found):
                    assessment["missing"].append(predicate)
                    continue
                if any(record.get("fact_state") == "CONFLICTING" for record in found) or _has_subject_conflict(found):
                    assessment["conflicts"].append(predicate)
                if any(_is_stale(record) for record in found):
                    assessment["stale"].append(predicate)
                if all(_is_inapplicable(record) for record in found):
                    assessment["inapplicable"].append(predicate)
                if any(_has_failed_verification(record) for record in found):
                    assessment["unverified"].append(predicate)
    result["selected_record_ids"] = sorted(set(result["selected_record_ids"]))
    for level in ("required", "optional"):
        result[level] = {key: sorted(set(values)) for key, values in result[level].items()}
    return result


def prepare_collection_request(request: Mapping[str, Any], modules: Mapping[str, Any] | str | Path, strategy: str) -> dict[str, Any]:
    """Constrain the existing collection planner to module-selected providers."""
    configuration = load_modules(modules)
    if strategy not in APPROVED_STRATEGIES:
        raise ModuleError("unsupported strategy")
    for module in configuration["modules"]:
        if module["kind"] != "PROMPT_CONFIG":
            allowed = module["system"]["strategies"]
            if allowed and strategy not in allowed:
                raise ModuleError("module is incompatible with selected strategy")
    context = next(module for module in configuration["modules"] if module["kind"] == "CONTEXT")
    result = deepcopy(dict(request))
    policy = result.setdefault("collection_policy", {})
    if not isinstance(policy, dict):
        raise ModuleError("collection policy must be an object")
    if any(key in policy for key in ("task_definitions", "provider_tasks", "tasks")):
        raise ModuleError("module-driven collection does not support explicit task overrides")
    providers = set(context["system"]["planner_providers"])
    restricted = policy.get("enabled_providers", policy.get("allowed_provider_ids", policy.get("auto_providers")))
    if restricted is not None:
        providers.intersection_update(_unique_strings(restricted, "policy providers"))
    policy["enabled_providers"] = sorted(providers)
    if policy.get("read_only", True) is not True:
        raise ModuleError("collection policy must remain read-only")
    policy.setdefault("automatic_acquisition", True)
    policy["read_only"] = True
    return result
