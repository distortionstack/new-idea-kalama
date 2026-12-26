"""Offline dispatch integration; no inference or patch execution."""
from dataclasses import replace
import json
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from standalone_patch_assist.pipeline import PipelineError
from standalone_patch_assist.profile_pipeline import compose_profiled_bundle, write_profiled_outputs
from standalone_patch_assist.tests.test_profile_pipeline import BASE
from research_profiles.viper.decision import decide


class ProfileDispatchTests(unittest.TestCase):
    def setUp(self):
        self.bundle = json.loads(BASE.read_text())

    def test_alternative_profiles_preserve_decision_sidecars(self):
        for profile in ('self_patch', 'fixing_outside_the_box'):
            with self.subTest(profile=profile):
                result = compose_profiled_bundle(self.bundle, profile=profile)
                self.assertNotEqual(result.decision.status, 'RULES_PENDING')
                self.assertTrue(result.decision.applied_rule_ids)
                decision_artifact = result.decision.to_dict()
                decision_artifact.pop('execution_mechanism_id')
                for alternative in decision_artifact['alternatives']:
                    alternative.pop('execution_mechanism_id')
                self.assertEqual(result.manifest['decision_result'], decision_artifact)
                expected_prompt = 'COMPOSED' if result.prompt_result else 'NOT_APPLICABLE'
                self.assertEqual(result.manifest['prompt_composition'], expected_prompt)
                with tempfile.TemporaryDirectory() as directory:
                    files = write_profiled_outputs(directory, self.bundle, result)
                    self.assertEqual(set(files), {'evidence_bundle.json', 'controls.json', 'decision_result.json', 'decision_manifest.json'})
                    with self.assertRaises(PipelineError):
                        write_profiled_outputs(directory, self.bundle, result)

    def test_viper_default_and_explicit_outputs_identical(self):
        default = compose_profiled_bundle(self.bundle)
        explicit = compose_profiled_bundle(self.bundle, profile='viper')
        with tempfile.TemporaryDirectory() as directory:
            left = write_profiled_outputs(Path(directory) / 'left', self.bundle, default)
            right = write_profiled_outputs(Path(directory) / 'right', self.bundle, explicit)
            self.assertEqual(set(left), set(right))
            for name in left:
                self.assertEqual(Path(left[name]).read_bytes(), Path(right[name]).read_bytes())

    def test_unknown_status_rejected(self):
        decision = replace(decide(self.bundle, {}), status='UNKNOWN')
        with patch('standalone_patch_assist.profile_pipeline.decide', return_value=decision):
            with self.assertRaises(PipelineError):
                compose_profiled_bundle(self.bundle)

    def test_debian_ecosystem_alias_does_not_create_profile_specific_conflict(self):
        root = Path(__file__).resolve().parents[2]
        bundle = json.loads((root / 'research/experiments/EXP-01-20261218/test_cases/evidence_bundle.json').read_text())
        for profile in ('self_patch', 'fixing_outside_the_box'):
            with self.subTest(profile=profile):
                result = compose_profiled_bundle(bundle, profile=profile)
                self.assertNotEqual(result.decision.status, 'CONFLICTING_EVIDENCE')
