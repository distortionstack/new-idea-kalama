from __future__ import annotations

import json
import unittest

from standalone_patch_assist.config import (
    ALLOWED_OBJECTIVES,
    ALLOWED_READINESS,
    ALLOWED_MODES,
    ALLOWED_STRATEGIES,
    COMMAND_GENERATION_READINESS,
    CONTROL_NAMES,
    DEFAULT_CONFIG,
    DEFAULT_OBJECTIVE,
    DEFAULT_READINESS,
    DEFAULT_UNSPECIFIED_CONTROLS,
    MAX_OUTPUT_CHARS,
    MAX_PROMPT_CHARS,
    PromptConfig,
    PromptConfigError,
    READY_COMMAND_GENERATION_RESPONSE_SCHEMA,
    UNSPECIFIED,
    deserialize_config,
    response_schema_for,
    serialize_config,
    validate_config,
    validate_limits,
)


class PromptConfigTests(unittest.TestCase):
    def test_default_is_versioned_bounded_and_replay_disabled(self):
        self.assertEqual(DEFAULT_CONFIG.version, "1.0.0")
        self.assertEqual(DEFAULT_CONFIG.strategy, "PACKAGE_CHANGE")
        self.assertEqual(DEFAULT_CONFIG.mode, "PROPOSAL")
        self.assertEqual(DEFAULT_CONFIG.objective, DEFAULT_OBJECTIVE)
        self.assertEqual(DEFAULT_CONFIG.readiness, DEFAULT_READINESS)
        self.assertTrue(DEFAULT_CONFIG.require_provenance)
        self.assertFalse(DEFAULT_CONFIG.safe_replay)
        self.assertEqual(dict(DEFAULT_CONFIG.controls), DEFAULT_UNSPECIFIED_CONTROLS)
        self.assertEqual(DEFAULT_CONFIG.unspecified_controls, CONTROL_NAMES)
        self.assertEqual(DEFAULT_CONFIG, deserialize_config(serialize_config(DEFAULT_CONFIG)))

    def test_allowed_strategy_and_mode_values(self):
        for strategy in ALLOWED_STRATEGIES:
            for mode in ALLOWED_MODES:
                self.assertEqual(PromptConfig(strategy=strategy, mode=mode).strategy, strategy)

    def test_objectives_and_readiness_are_explicit_and_compatible(self):
        for objective in ALLOWED_OBJECTIVES:
            config = PromptConfig(objective=objective, readiness="INFORMATION_REQUIRED")
            self.assertEqual(config.objective, objective)
            self.assertEqual(config.readiness, "INFORMATION_REQUIRED")
        ready = PromptConfig(
            objective=DEFAULT_OBJECTIVE,
            readiness="READY_FOR_COMMAND_GENERATION",
        )
        self.assertIn(ready.readiness, COMMAND_GENERATION_READINESS)
        self.assertEqual(set(ALLOWED_READINESS), {
            "READY",
            "READY_FOR_COMMAND_GENERATION",
            "PATCH_GENERATION",
            "INFORMATION_REQUIRED",
        })
        for objective in ALLOWED_OBJECTIVES - {DEFAULT_OBJECTIVE}:
            with self.subTest(objective=objective), self.assertRaises(PromptConfigError):
                PromptConfig(objective=objective, readiness="READY_FOR_COMMAND_GENERATION")

    def test_unspecified_controls_never_select_a_policy(self):
        self.assertEqual(DEFAULT_CONFIG.controls["fix_selection_policy"], UNSPECIFIED)
        explicit = PromptConfig(
            controls={
                "fix_strategy": "PACKAGE_CHANGE",
                "component_origin": "OS_PACKAGE",
                "fix_source": "PACKAGE_REPOSITORY",
                "fix_selection_policy": "MINIMUM_FIXED",
            }
        )
        self.assertEqual(explicit.unspecified_controls, ())
        with self.assertRaises(PromptConfigError):
            PromptConfig(controls={"fix_strategy": "DEPENDENCY_CHANGE"})
        with self.assertRaises(PromptConfigError):
            PromptConfig(controls={"fix_selection_policy": "LATEST"})
        with self.assertRaises(PromptConfigError):
            PromptConfig(controls={"unknown": UNSPECIFIED})

    def test_response_schema_metadata_is_machine_readable_and_state_specific(self):
        info = DEFAULT_CONFIG.response_schema_metadata()
        self.assertEqual(info["type"], "object")
        self.assertEqual(info["required"], ["missing_information"])
        self.assertNotIn("ordered_patch_commands", info["properties"])

        ready = PromptConfig(
            objective=DEFAULT_OBJECTIVE,
            readiness="READY_FOR_COMMAND_GENERATION",
        )
        schema = ready.response_schema_metadata()
        self.assertEqual(schema, READY_COMMAND_GENERATION_RESPONSE_SCHEMA)
        self.assertIn("ordered_patch_commands", schema["required"])
        self.assertIn("remediation_script", schema["required"])
        self.assertIn("script_language", schema["required"])
        schema["required"].clear()
        self.assertTrue(ready.response_schema_metadata()["required"])
        self.assertEqual(
            response_schema_for(DEFAULT_OBJECTIVE, "INFORMATION_REQUIRED")["required"],
            ["missing_information"],
        )

    def test_legacy_mapping_keeps_defaults_and_schema_is_not_overridable(self):
        legacy = {
            "version": "1.0.0",
            "strategy": "PACKAGE_CHANGE",
            "mode": "PROPOSAL",
            "format": "JSON",
            "max_prompt_chars": 32000,
            "max_output_chars": 16000,
            "require_provenance": True,
            "source_requirements": ["source_id", "source_kind", "locator"],
            "safe_replay": False,
        }
        self.assertEqual(validate_config(legacy).objective, DEFAULT_OBJECTIVE)
        positional = PromptConfig(
            "1.0.0",
            "PACKAGE_CHANGE",
            "PROPOSAL",
            "JSON",
            32000,
            16000,
            True,
            ("source_id", "source_kind", "locator"),
            False,
        )
        self.assertEqual(positional.max_prompt_chars, 32000)
        self.assertEqual(positional.objective, DEFAULT_OBJECTIVE)
        altered = dict(DEFAULT_CONFIG.response_schema_metadata())
        altered["required"] = []
        with self.assertRaises(PromptConfigError):
            PromptConfig(response_schema=altered)

    def test_provenance_requirements_and_safe_replay(self):
        self.assertEqual(DEFAULT_CONFIG.source_requirements, ("source_id", "source_kind", "locator"))
        with self.assertRaises(PromptConfigError):
            PromptConfig(source_requirements=())
        with self.assertRaises(PromptConfigError):
            PromptConfig(safe_replay=True, require_provenance=False)
        self.assertTrue(PromptConfig(safe_replay=True).safe_replay)

    def test_invalid_enums_version_and_limits_are_rejected(self):
        invalid = (
            {"strategy": "UNKNOWN"},
            {"mode": "REPLAY"},
            {"version": "2.0.0"},
            {"max_prompt_chars": 0},
            {"max_output_chars": MAX_OUTPUT_CHARS + 1},
            {"safe_replay": "yes"},
        )
        for changes in invalid:
            with self.subTest(changes=changes), self.assertRaises(PromptConfigError):
                PromptConfig(**changes)

    def test_text_limits_are_enforced(self):
        validate_limits("p" * MAX_PROMPT_CHARS, "o" * MAX_OUTPUT_CHARS)
        with self.assertRaises(PromptConfigError):
            DEFAULT_CONFIG.validate_limits("p" * (DEFAULT_CONFIG.max_prompt_chars + 1), "")
        with self.assertRaises(PromptConfigError):
            validate_limits("", "o" * (DEFAULT_CONFIG.max_output_chars + 1))

    def test_mapping_validation_is_strict_and_serialization_is_canonical(self):
        data = DEFAULT_CONFIG.to_dict()
        self.assertEqual(validate_config(data), DEFAULT_CONFIG)
        self.assertEqual(json.loads(serialize_config(data)), data)
        with self.assertRaises(PromptConfigError):
            validate_config({**data, "unexpected": True})
        with self.assertRaises(PromptConfigError):
            deserialize_config("not-json")


if __name__ == "__main__":
    unittest.main()
