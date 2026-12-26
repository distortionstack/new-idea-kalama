"""D01 draft configuration checks; synthetic composition is not VIPER data."""
import json
from pathlib import Path
import unittest

from standalone_patch_assist import prompt_composition as composition
from standalone_patch_assist import research_taxonomy as taxonomy
from standalone_patch_assist.templates.base import COMMON_INSTRUCTIONS
from standalone_patch_assist.templates.package_change import PACKAGE_CHANGE_TEMPLATE
from standalone_patch_assist.templates.dependency_change import DEPENDENCY_CHANGE_TEMPLATE
from standalone_patch_assist.templates.artifact_replacement import ARTIFACT_REPLACEMENT_TEMPLATE
from standalone_patch_assist.templates.base_image_change import BASE_IMAGE_CHANGE_TEMPLATE
from standalone_patch_assist.tests.contracts import test_classification_prompt

CONFIG = Path(__file__).resolve().parents[2] / 'prompt_configs'


class ViperDraftTests(unittest.TestCase):
    def test_inventory_accounts_for_user_hierarchy_and_is_not_taxonomy(self):
        inventory = json.loads((CONFIG / 'viper_taxonomy_inventory.json').read_text())
        children = {
            'PACKAGE_CHANGE': ['SYSTEM_MANAGED_PACKAGE', 'LANGUAGE_MANAGED_PACKAGE', 'ENVIRONMENT_MANAGED_PACKAGE'],
            'DEPENDENCY_CHANGE': ['DIRECT_DEPENDENCY', 'PROPERTY_MANAGED_DEPENDENCY', 'CENTRAL_MANAGED_DEPENDENCY', 'TRANSITIVE_DEPENDENCY', 'LOCKFILE_MANAGED_DEPENDENCY'],
            'ARTIFACT_REPLACEMENT': ['STANDALONE_ARTIFACT', 'PACKAGED_APPLICATION', 'EMBEDDED_ARTIFACT', 'PREBUILT_DISTRIBUTION'],
            'BASE_IMAGE_CHANGE': ['OS_BASE_IMAGE', 'RUNTIME_BASE_IMAGE', 'APPLICATION_BASE_IMAGE', 'CUSTOM_BASE_IMAGE'],
        }
        expected = {'FIX_STRATEGY': None}
        for parent, values in children.items():
            expected[parent] = 'FIX_STRATEGY'
            expected.update({value: parent for value in values})
        self.assertEqual({x['id']: x['parent_id'] for x in inventory['categories']}, expected)
        self.assertEqual(len(inventory['categories']), 21)
        self.assertTrue(all(x['definition'] is None for x in inventory['categories']))
        self.assertIsNone(inventory['cardinality'])
        with self.assertRaises(taxonomy.TaxonomyError):
            taxonomy.validate_taxonomy(inventory)

    def test_registry_preserves_existing_and_context_is_verbatim(self):
        history = {}
        old = composition.load_registry(CONFIG / 'modules.json', history)
        new = composition.load_registry(CONFIG / 'viper_baseline_modules.json', history)
        for ident, value in old.items():
            self.assertEqual(value, new[ident])
        expected = {
            'viper.policy.evidence': ' '.join(COMMON_INSTRUCTIONS[:3]),
            'viper.context.package': '\n'.join(PACKAGE_CHANGE_TEMPLATE.factual_evidence),
            'viper.context.dependency': '\n'.join(DEPENDENCY_CHANGE_TEMPLATE.factual_evidence),
            'viper.context.artifact': '\n'.join(ARTIFACT_REPLACEMENT_TEMPLATE.factual_evidence),
            'viper.context.image': '\n'.join((BASE_IMAGE_CHANGE_TEMPLATE.factual_evidence[0], BASE_IMAGE_CHANGE_TEMPLATE.factual_evidence[2])),
        }
        for ident, content in expected.items():
            self.assertEqual(new[(ident, '1.0.0')]['content'], content)
        profile = composition.load_profile(CONFIG / 'viper_baseline_draft.json')
        self.assertEqual(profile['profile_id'], 'viper_classification_baseline_draft')
        modules = composition.resolve(new, profile)
        self.assertEqual({m['module_id'] for m in modules if m['module_id'].startswith('viper.')}, set(expected))

    def test_profile_plumbing_with_synthetic_inputs_only(self):
        case = test_classification_prompt.ClassificationPromptTests()
        case.setUp()
        args = dict(snapshots={}, expected_snapshot_hashes={}, max_prompt_bytes=1000000, **case.expected)
        one = composition.compose_classification(CONFIG/'viper_baseline_modules.json', CONFIG/'viper_baseline_draft.json', case.taxonomy, case.projection, **args)
        self.assertEqual(one, composition.compose_classification(CONFIG/'viper_baseline_modules.json', CONFIG/'viper_baseline_draft.json', case.taxonomy, case.projection, **args))
        self.assertEqual(one['manifest']['taxonomy_id'], case.taxonomy['taxonomy_id'])
        self.assertEqual(one['manifest']['projection_hash'], case.expected['expected_projection_hash'])
        self.assertNotIn('SYSTEM_MANAGED_PACKAGE', one['prompt'])


if __name__ == '__main__':
    unittest.main()
