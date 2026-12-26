import json
from pathlib import Path

from standalone_patch_assist.config import PromptConfig
from standalone_patch_assist.pipeline import compose_validated_bundle
from standalone_patch_assist.formatting.formatter import _render


def test_unresolved_instances_preserve_subjects_and_do_not_conflict():
    path = Path(__file__).parents[1] / 'artifacts/ppg-bug-01/fresh/evidence_bundle.json'
    bundle = json.loads(path.read_text())
    result = compose_validated_bundle(bundle, PromptConfig(strategy='PACKAGE_CHANGE'))
    assert result.mode == 'PATCH_GENERATION'
    assert result.readiness['generation_readiness']['status'] == 'READY'
    assert not result.readiness['conflicts']
    data = result.patch_prompt_input['collected_facts']['component']['data']
    assert data['ecosystem'] and data['installed_version']
    projection = result.formatted['context_projection']
    subjects = {x['subject_ref'] for x in projection['identity_context'] if x.get('identity', {}).get('identity_state') == 'UNRESOLVED'}
    rendered = _render({'context_projection': projection}, [])
    assert all(subject in rendered for subject in subjects)
    for name in ('apache2', 'apache2-bin', 'apache2-data', 'apache2-utils', 'apache2.2-common'):
        assert name in result.prompt
