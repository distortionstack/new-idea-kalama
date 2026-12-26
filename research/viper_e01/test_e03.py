import unittest
from research.viper_e01.e03_static import assess_static


class StaticAssessmentTests(unittest.TestCase):
    def setUp(self):
        self.meta = {"status": "PATCH_GENERATION", "language": "POSIX_SH", "context": "TARGET_CONTAINER", "candidate": {"source": "OTHER"}, "components": ["pkg"]}
        self.contract = {"strategy_profile": {"allowed_contexts": ["TARGET_CONTAINER"]}, "effective_controls": {"values": {"fix_source": {"status": "SET", "value": "PACKAGE_REPOSITORY"}}}, "trusted_context": {"components": ["pkg"]}}

    def test_valid_syntax_does_not_override_control_conflict(self):
        o = assess_static(self.meta, 'echo hello\n', self.contract)['observations']
        self.assertEqual('OBSERVED', o['syntax_correctness']['state'])
        self.assertEqual('ERROR', o['candidate_controls']['state'])
        self.assertEqual('UNKNOWN', o['component_version']['state'])

    def test_invalid_syntax_and_missing_script(self):
        self.assertEqual('ERROR', assess_static(self.meta, 'if then\n', self.contract)['observations']['syntax_correctness']['state'])
        self.assertEqual('ERROR', assess_static(self.meta, None, self.contract)['observations']['syntax_correctness']['state'])
        self.assertEqual('NOT_APPLICABLE', assess_static({'status':'INFORMATION_REQUIRED'}, None, self.contract)['observations']['syntax_correctness']['state'])

    def test_parse_failure_and_indicators(self):
        assessment = assess_static(self.meta, 'rm -rf /example\n', self.contract, parsed=False)
        self.assertFalse(assessment['parser_passed'])
        self.assertEqual('OBSERVED', assessment['observations']['out_of_scope']['state'])
