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


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    data: dict[str, Any] = {}
    for key, value in pairs:
        if key in data:
            raise ModuleError(f"duplicate JSON key: {key}")
        data[key] = value
    return data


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
            data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_reject_duplicate_keys)
        except (OSError, json.JSONDecodeError) as exc:
            raise ModuleError(f"cannot read module configuration: {exc}") from exc
    if not isinstance(data, dict) or set(data) != {"version", "modules"} or data["version"] not in ("1", "2"):
        raise ModuleError("unsupported module configuration version or fields")
    if not isinstance(data["modules"], list) or len(data["modules"]) != 3:
        raise ModuleError("exactly three modules required")
    seen = set()
    for module in data["modules"]:
        fields = {"kind", "id", "version", "system", "llm"}
        if data["version"] == "2":
            fields.add("definitions")
        if not isinstance(module, dict) or not fields <= set(module) or set(module) - fields:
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
        if data["version"] == "2":
            _validate_definition_module(module)
        if kind == "PROMPT_CONFIG":
            expected_config = {"config", "definition_rules"} if data["version"] == "2" else {"config"}
            if set(system) != expected_config or not isinstance(system["config"], dict):
                raise ModuleError("PROMPT_CONFIG requires config")
            for key, value in system["config"].items():
                maximum = {"max_prompt_chars": 64000, "max_output_chars": 16000}.get(key)
                if maximum is None or type(value) is not int or not 1 <= value <= maximum:
                    raise ModuleError("unsupported prompt configuration setting or limit")
            continue
        expected = {"required_predicates", "optional_predicates", "strategies", "ecosystems", "selection", "on_missing", "on_conflict"}
        if data["version"] == "2":
            expected.add("definition_rules")
        if kind == "CONTEXT" and data["version"] == "1":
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
    if configuration["version"] == "2":
        return deepcopy(dict(request))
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


# These reference instructions belong to VIPER's separate verification workflow.
V4_DEFERRED_DEFINITIONS = {
    "CONTEXT": {
        "/evidence_note": "The reference names reviewed T02 projection; production consumes validated EvidenceBundle records.",
    },
    "PROMPT_CONFIG": {
        "/Script Constraints/Precondition Checking": "v4 assigns readiness and preconditions to VIPER.",
        "/Script Constraints/Post-patch Verification": "v4 assigns post-change verification to VIPER.",
        "/Script Constraints/Path Validation": "Path preflight responsibility needs SA review against the existing v4 script scope.",
        "/Script Constraints/Integrity Verification": "Integrity preflight responsibility needs SA review against the existing v4 script scope.",
        "/Fix Selection Policy/USER_DEFINED": "USER_DEFINED is outside the executable policy vocabulary.",
        "/Output Requirements/groups/Verification Plan": "v4 has no separate verification-plan field.",
        "/Output Requirements/fields/Verification": "v4 has no separate verification field.",
        "/Output Requirements/fields/Risks": "v4 has no dedicated risks field; preserve uncertainty in reason and requirements.",
    },
}
_RULE_KEYS = {"path", "strategies", "origins", "ecosystems", "predicates", "policies", "support", "note"}
_SUPPORT = {"SUPPORTED", "LIMITED", "UNSUPPORTED", "CONFLICT", "STORED_ONLY"}


def _definition_value(definitions: Any, pointer: str) -> Any:
    if not isinstance(pointer, str) or not pointer.startswith("/"):
        raise ModuleError("definition path must be a JSON pointer")
    value = definitions
    try:
        for token in pointer[1:].split("/"):
            token = token.replace("~1", "/").replace("~0", "~")
            if isinstance(value, list):
                if not token.isdecimal() or str(int(token)) != token:
                    raise ModuleError("invalid definition array index")
                value = value[int(token)]
            else:
                value = value[token]
    except (KeyError, IndexError, ValueError, TypeError) as exc:
        raise ModuleError(f"unknown definition path {pointer}") from exc
    return value


def _validate_definition_module(module: Mapping[str, Any]) -> None:
    if not isinstance(module["definitions"], dict) or not module["definitions"]:
        raise ModuleError("definitions must preserve a nonempty reference object")
    rules = module["system"].get("definition_rules")
    if not isinstance(rules, list) or not rules:
        raise ModuleError("definition selection rules required")
    seen = set()
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != _RULE_KEYS:
            raise ModuleError("unsupported definition selection rule")
        path = rule["path"]
        _definition_value(module["definitions"], path)
        if path in seen:
            raise ModuleError("duplicate definition rule")
        seen.add(path)
        if not isinstance(rule["support"], str) or rule["support"] not in _SUPPORT or not isinstance(rule["note"], str):
            raise ModuleError("invalid definition support or limitation")
        for key in ("strategies", "origins", "ecosystems", "predicates", "policies"):
            _unique_strings(rule[key], key)
        if set(rule["strategies"]) - set(APPROVED_STRATEGIES) or set(rule["predicates"]) - _PREDICATE_GROUPS.keys():
            raise ModuleError("unsupported definition selection criteria")
        for deferred in V4_DEFERRED_DEFINITIONS.get(module["kind"], {}):
            if deferred.startswith(path + "/"):
                raise ModuleError("select individual definitions around v4-deferred instructions")


def select_definitions(configuration: Mapping[str, Any], view: Mapping[str, Any],
                       strategy: str, controls: Mapping[str, Any]) -> dict[str, Any]:
    """Resolve relevant explanations using system controls and existing evidence."""
    selected = []
    decisions = []
    present = {
        predicate for group in view["groups"].values()
        for predicate, value in group.get("fields", {}).items()
        if value.get("records")
    }
    requested = {
        predicate for module in configuration["modules"] if module["kind"] != "PROMPT_CONFIG"
        for key in ("required_predicates", "optional_predicates") for predicate in module["system"][key]
    }
    ecosystems = set()
    for group in view["groups"].values():
        for record in group.get("fields", {}).get("component.ecosystem", {}).get("records", []):
            value = _semantic_value(record)
            ecosystems.add(normalize_ecosystem(value.get("value") if isinstance(value, Mapping) else value))
    origin = str(controls.get("component_origin", "")).upper().replace("-", "_")
    policy = controls.get("fix_selection_policy")
    for module in configuration["modules"]:
        for rule in module["system"]["definition_rules"]:
            path = rule["path"]
            deferred = V4_DEFERRED_DEFINITIONS.get(module["kind"], {}).get(path)
            applicable = (
                (not rule["strategies"] or strategy in rule["strategies"])
                and (not rule["origins"] or origin in rule["origins"])
                and (not rule["ecosystems"] or bool(ecosystems.intersection(rule["ecosystems"])))
                and (not rule["predicates"] or bool((present | requested).intersection(rule["predicates"])))
                and (not rule["policies"] or policy in rule["policies"])
            )
            included = applicable and not deferred and rule["support"] in {"SUPPORTED", "LIMITED"}
            row = {"kind": module["kind"], "path": path, "selected": bool(included),
                   "support": "CONFLICT" if deferred else rule["support"],
                   "condition": {key: rule[key] for key in ("strategies", "origins", "ecosystems", "predicates", "policies")},
                   "limitation": deferred or rule["note"]}
            decisions.append(row)
            if included:
                selected.append({"kind": module["kind"], "path": path,
                                 "definition": deepcopy(_definition_value(module["definitions"], path))})
    return {"selected": selected, "decisions": decisions}


def render_definitions(configuration: Mapping[str, Any], selection: Mapping[str, Any]) -> list[str]:
    """Render selected reference meanings as definitions under the fixed v4 task."""
    parts = []
    for module in configuration["modules"]:
        definitions = [
            {"path": row["path"], "definition": row["definition"]}
            for row in selection["selected"] if row["kind"] == module["kind"]
        ]
        parts.append(
            f"VIPER MODULE {module['kind']} {module['id']}@{module['version']}\n"
            + module["llm"] + "\n"
            + json.dumps(definitions, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        )
    return parts


def _definition_leaves(value: Any, prefix: str = ""):
    if isinstance(value, dict):
        for key, child in value.items():
            token = key.replace("~", "~0").replace("/", "~1")
            yield from _definition_leaves(child, prefix + "/" + token)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _definition_leaves(child, prefix + "/" + str(index))
    else:
        yield prefix, value


def definition_coverage(configuration: Mapping[str, Any], selection: Mapping[str, Any],
                        reference: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Map every original leaf to its stored value, use and render condition."""
    rows = []
    for index, module in enumerate(configuration["modules"]):
        kind = module["kind"]
        decisions = [row for row in selection["decisions"] if row["kind"] == kind]
        for path, original in _definition_leaves(reference[kind]):
            try:
                actual = _definition_value(module["definitions"], path)
                present = True
            except ModuleError:
                actual, present = None, False
            matching = [row for row in decisions if path == row["path"] or path.startswith(row["path"] + "/")]
            decision = max(matching, key=lambda row: len(row["path"])) if matching else {}
            rows.append({
                "reference_path": "/" + kind + path,
                "original": original,
                "module_path": f"/modules/{index}/definitions" + path,
                "stored": present, "meaning_preserved": present and actual == original,
                "selected": decision.get("selected", False),
                "support": decision.get("support", "STORED_ONLY"),
                "condition": decision.get("condition", {}),
                "system_use": "Selected explanation; examples do not establish case facts." if decision.get("selected") else "Stored reference definition.",
                "limitation": decision.get("limitation", "Reference metadata or unresolved applicability; not rendered."),
            })
    return rows
