import json
import unittest

from standalone_patch_assist.templates import (
    APPROVED_STRATEGIES,
    ARTIFACT_REPLACEMENT_TEMPLATE,
    BASE_IMAGE_CHANGE_TEMPLATE,
    COMMON_INSTRUCTIONS,
    DEPENDENCY_CHANGE_TEMPLATE,
    PACKAGE_CHANGE_TEMPLATE,
    STRATEGY_TEMPLATES,
    TemplateCompatibilityError,
    available_strategies,
    template_for_strategy,
    validate_compatibility,
)
from standalone_patch_assist.templates.base import (
    CANDIDATE_ANALYSIS,
    INFORMATION_REQUIRED,
    PATCH_COMMAND_GENERATION,
    PATCH_GENERATION,
    PATCH_PROPOSAL,
)


TEMPLATES = (
    PACKAGE_CHANGE_TEMPLATE,
    DEPENDENCY_CHANGE_TEMPLATE,
    ARTIFACT_REPLACEMENT_TEMPLATE,
    BASE_IMAGE_CHANGE_TEMPLATE,
)


class StrategyTemplateTests(unittest.TestCase):
    def test_exactly_four_strategies_are_exported(self):
        self.assertEqual(
            ("PACKAGE_CHANGE", "DEPENDENCY_CHANGE", "ARTIFACT_REPLACEMENT", "BASE_IMAGE_CHANGE"),
            APPROVED_STRATEGIES,
        )
        self.assertEqual(APPROVED_STRATEGIES, available_strategies())
        self.assertEqual(APPROVED_STRATEGIES, tuple(STRATEGY_TEMPLATES))
        self.assertEqual(TEMPLATES, tuple(STRATEGY_TEMPLATES.values()))

    def test_each_template_separates_evidence_unknowns_controls_and_review(self):
        for template in TEMPLATES:
            with self.subTest(strategy=template.strategy):
                data = template.to_dict()
                for key in ("factual_evidence", "unknowns", "controls", "manual_review"):
                    self.assertTrue(data[key])
                self.assertEqual(
                    {"FIX_STRATEGY", "COMPONENT_ORIGIN", "FIX_SOURCE", "FIX_SELECTION_POLICY"},
                    set(data["controls"]),
                )
                self.assertEqual(template.strategy, data["FIX_STRATEGY"])
                self.assertTrue(data["strategy_requirements"]["required_fields"])
                self.assertTrue(data["objective_requirements"][PATCH_COMMAND_GENERATION]["commands_required_for_human_review"])
                self.assertTrue(data["objective_requirements"][INFORMATION_REQUIRED]["request_missing_information"])
                self.assertEqual(list(COMMON_INSTRUCTIONS), data["shared_instructions"])
                self.assertEqual(template, template_for_strategy(template.strategy))

    def test_templates_are_instruction_safe_and_proposal_only(self):
        for template in TEMPLATES:
            payload = json.dumps(template.to_dict(), sort_keys=True).lower()
            self.assertIn("collector does not choose a strategy", payload)
            self.assertIn("human review", payload)
            self.assertNotIn("do not generate or run commands", payload)
            self.assertIn("never execute or approve", payload)
            self.assertNotIn("execution succeeded", payload)
            self.assertNotIn("remediation succeeded", payload)

    def test_objective_rendering_has_distinct_safe_output_contracts(self):
        for template in TEMPLATES:
            with self.subTest(strategy=template.strategy):
                context = {field: "known" for field in template.required_fields}
                command = template.render(PATCH_COMMAND_GENERATION, context)
                legacy = template.render(PATCH_GENERATION, context)
                information = template.render(INFORMATION_REQUIRED, {})

                self.assertIn("PATCH_COMMAND_GENERATION", command)
                self.assertIn("complete executable remediation script is required for human review", command)
                self.assertIn("never execute or approve", command)
                self.assertNotIn("Missing information must be requested", command)
                self.assertEqual(command, legacy)
                self.assertIn("INFORMATION_REQUIRED", information)
                self.assertIn("Request missing information", information)
                self.assertIn(template.required_fields[0], information)
                self.assertNotIn("commands required for human review", information)
                mode_information = template.render(
                    PATCH_COMMAND_GENERATION,
                    {},
                    mode=INFORMATION_REQUIRED,
                )
                self.assertIn("INFORMATION_REQUIRED", mode_information)
                self.assertNotIn("complete executable remediation script is required", mode_information)
                self.assertNotIn("remediation_script", mode_information)

                self.assertIn(CANDIDATE_ANALYSIS, template.render(CANDIDATE_ANALYSIS, {}))
                self.assertIn(PATCH_PROPOSAL, template.render(PATCH_PROPOSAL, {}))

                supplied = template.render(
                    INFORMATION_REQUIRED,
                    {},
                    missing_information=("user-supplied control",),
                )
                self.assertIn("user-supplied control", supplied)

    def test_rendering_preserves_missing_requirements_in_command_objective(self):
        rendered = PACKAGE_CHANGE_TEMPLATE.render(
            PATCH_COMMAND_GENERATION,
            {"package_identity": "openssl"},
        )
        self.assertIn("complete executable remediation script is required for human review", rendered)
        self.assertIn("Missing information must be requested", rendered)
        self.assertIn("vulnerability.fixed_versions", rendered)

    def test_strategy_specific_requirements_are_distinct_and_composable(self):
        requirements = {template.strategy: template.strategy_requirements for template in TEMPLATES}
        self.assertEqual(
            requirements["PACKAGE_CHANGE"]["required_fields"],
            (
                "vulnerability.fixed_versions",
                "component.name",
                "component.ecosystem",
                "component.installed_version",
                "environment.os",
            ),
        )
        self.assertIn("dependency.manifests", requirements["DEPENDENCY_CHANGE"]["required_fields"])
        self.assertIn("artifact.digest", requirements["ARTIFACT_REPLACEMENT"]["optional_fields"])
        self.assertIn("build.base_images", requirements["BASE_IMAGE_CHANGE"]["optional_fields"])
        self.assertNotEqual(
            requirements["PACKAGE_CHANGE"], requirements["DEPENDENCY_CHANGE"]
        )

    def test_template_serialization_is_deterministic(self):
        for template in TEMPLATES:
            self.assertEqual(template.to_dict(), template.to_dict())
            self.assertEqual(
                json.dumps(template.to_dict(), sort_keys=True),
                json.dumps(template.to_dict(), sort_keys=True),
            )

    def test_unknown_strategy_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "^unsupported strategy: UNKNOWN$"):
            template_for_strategy("UNKNOWN")


class StrategyTemplateCompatibilityTests(unittest.TestCase):
    def test_compatible_context_is_accepted_without_inference(self):
        validate_compatibility(
            PACKAGE_CHANGE_TEMPLATE,
            {"package_identity": "openssl", "component_origin": "os-package", "ecosystem": "debian"},
        )
        validate_compatibility(PACKAGE_CHANGE_TEMPLATE, {"package_identity": "openssl"})

    def test_incompatible_context_is_rejected_deterministically(self):
        context = {"package_identity": "openssl", "component_origin": "os-package", "ecosystem": "maven"}
        messages = []
        for _ in range(2):
            with self.assertRaises(TemplateCompatibilityError) as raised:
                validate_compatibility(PACKAGE_CHANGE_TEMPLATE, context)
            messages.append(str(raised.exception))
        self.assertEqual(messages[0], messages[1])

    def test_missing_context_and_declared_strategy_mismatch_are_rejected(self):
        with self.assertRaisesRegex(TemplateCompatibilityError, "^missing context: artifact_identity$"):
            validate_compatibility(ARTIFACT_REPLACEMENT_TEMPLATE, {"ecosystem": "java"})

        with self.assertRaisesRegex(
            TemplateCompatibilityError,
            "^context strategy 'BASE_IMAGE_CHANGE' does not match PACKAGE_CHANGE$",
        ):
            validate_compatibility(
                PACKAGE_CHANGE_TEMPLATE,
                {"package_identity": "openssl", "strategy": "BASE_IMAGE_CHANGE"},
            )

    def test_control_aliases_and_selection_policy_are_validated(self):
        validate_compatibility(
            PACKAGE_CHANGE_TEMPLATE,
            {
                "package_identity": "openssl",
                "FIX_STRATEGY": "PACKAGE_CHANGE",
                "FIX_SELECTION_POLICY": "MINIMUM_FIXED",
            },
        )
        with self.assertRaisesRegex(ValueError, "unsupported FIX_SELECTION_POLICY"):
            validate_compatibility(
                PACKAGE_CHANGE_TEMPLATE,
                {"package_identity": "openssl", "FIX_SELECTION_POLICY": "PICK_ONE"},
            )

    def test_command_objective_validation_requires_strategy_fields(self):
        with self.assertRaisesRegex(TemplateCompatibilityError, "missing context: vulnerability.fixed_versions"):
            validate_compatibility(
                PACKAGE_CHANGE_TEMPLATE,
                {"package_identity": "openssl"},
                objective=PATCH_COMMAND_GENERATION,
            )
        context = {field: "known" for field in PACKAGE_CHANGE_TEMPLATE.required_fields}
        validate_compatibility(
            PACKAGE_CHANGE_TEMPLATE,
            context,
            objective=PATCH_COMMAND_GENERATION,
        )

    def test_cross_strategy_origin_is_rejected_not_corrected(self):
        with self.assertRaisesRegex(TemplateCompatibilityError, "incompatible with DEPENDENCY_CHANGE"):
            validate_compatibility(
                DEPENDENCY_CHANGE_TEMPLATE,
                {"dependency_coordinates": "org.example:lib", "component_origin": "os-package"},
            )


if __name__ == "__main__":
    unittest.main()
