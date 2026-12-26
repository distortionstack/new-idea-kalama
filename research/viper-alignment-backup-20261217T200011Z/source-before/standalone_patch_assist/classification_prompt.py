"""Offline experimental classification; bytes budget is not a token count."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from jsonschema import Draft202012Validator
from standalone_patch_assist import research_taxonomy as tax
from standalone_patch_assist import classification_projection as proj

TEMPLATE_VERSION = '2'
SCHEMA = json.loads((Path(__file__).parent / 'contracts/v1/classification-response.schema.json').read_text(encoding='utf-8'))
VALIDATOR = Draft202012Validator(SCHEMA)


class ClassificationError(ValueError):
    """Invalid experiment, response, or context budget."""


def _verify(taxonomy, projection, expected_id, expected_version, expected_taxonomy_hash, expected_projection_hash):
    digest = tax.content_hash(taxonomy)
    if (taxonomy['taxonomy_id'], taxonomy['version'], digest) != (expected_id, expected_version, expected_taxonomy_hash):
        raise ClassificationError('taxonomy identity or content hash mismatch')
    if proj.projection_hash(projection) != expected_projection_hash:
        raise ClassificationError('projection hash mismatch')


def generate_prompt(taxonomy, projection, *, expected_taxonomy_id, expected_taxonomy_version,
                    expected_taxonomy_hash, expected_projection_hash, max_prompt_bytes):
    """Return prompt and reproducibility metadata; no evidence is truncated."""
    from standalone_patch_assist import prompt_composition as composition
    config = Path(__file__).parent / 'prompt_configs'
    try:
        result = composition.compose_classification(
            config / 'modules.json', config / 't03_baseline.json', taxonomy, projection,
            expected_taxonomy_id=expected_taxonomy_id, expected_taxonomy_version=expected_taxonomy_version,
            expected_taxonomy_hash=expected_taxonomy_hash, expected_projection_hash=expected_projection_hash,
            snapshots={}, expected_snapshot_hashes={}, max_prompt_bytes=max_prompt_bytes, _baseline=True)
    except composition.CompositionError as exc:
        raise ClassificationError(str(exc)) from exc
    prompt = result['prompt']
    return {'prompt': prompt, 'prompt_sha256': result['manifest']['prompt_hash'],
            'template_version': TEMPLATE_VERSION, 'prompt_bytes': len(prompt.encode('utf-8')),
            'transmitted_evidence_refs': result['manifest']['evidence_refs'], 'manifest': result['manifest']}



def validate_response(response, taxonomy, projection, *, expected_taxonomy_id, expected_taxonomy_version,
                      expected_taxonomy_hash, expected_projection_hash):
    """Check structure and references only; cannot establish semantic correctness."""
    _verify(taxonomy, projection, expected_taxonomy_id, expected_taxonomy_version, expected_taxonomy_hash, expected_projection_hash)
    try:
        json.dumps(response, ensure_ascii=False, allow_nan=False).encode('utf-8')
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise ClassificationError('response is not valid UTF-8 JSON') from exc
    errors = sorted(VALIDATOR.iter_errors(response), key=lambda e: (str(list(e.path)), e.message))
    if errors:
        raise ClassificationError(f'invalid response: {errors[0].message}')
    if (response['taxonomy_id'], response['taxonomy_version'], response['taxonomy_sha256'], response['projection_sha256']) != (expected_taxonomy_id, expected_taxonomy_version, expected_taxonomy_hash, expected_projection_hash):
        raise ClassificationError('response identity or hash mismatch')
    methods = {m['method_id']: m for m in projection['methods']}
    ids = [m['method_id'] for m in response['results']]
    if len(ids) != len(set(ids)) or set(ids) != set(methods):
        raise ClassificationError('missing, duplicate, or unexpected method ID')
    parents = {c['id']: c['parent_id'] for c in taxonomy['categories']}
    for result in response['results']:
        allowed_refs = set(methods[result['method_id']]['evidence_refs'])
        if not set(result['evidence_refs']) <= allowed_refs:
            raise ClassificationError('unknown or out-of-scope method evidence reference')
        selected, candidates = result['selected_categories'], result['candidate_categories']
        for items in (selected, candidates):
            category_ids = [item['category_id'] for item in items]
            if len(category_ids) != len(set(category_ids)) or not set(category_ids) <= parents.keys():
                raise ClassificationError('duplicate or unknown category')
            for item in items:
                if not set(item['evidence_refs']) <= allowed_refs:
                    raise ClassificationError('unknown or out-of-scope category evidence reference')
        selected_ids = {item['category_id'] for item in selected}
        for ident in selected_ids:
            parent = parents[ident]
            while parent is not None:
                if parent in selected_ids:
                    raise ClassificationError('ancestor and descendant selected together')
                parent = parents[parent]
        status = result['status']
        if status == 'CLASSIFIED' and (not selected or candidates or (taxonomy['cardinality'] == 'SINGLE' and len(selected) != 1) or result['unsupported_plausible']):
            raise ClassificationError('invalid CLASSIFIED result')
        if status == 'AMBIGUOUS' and (selected or len(candidates) + int(result['unsupported_plausible']) < 2):
            raise ClassificationError('invalid AMBIGUOUS result')
        if status == 'UNSUPPORTED' and (selected or candidates or not result['evidence_refs'] or result['unsupported_plausible']):
            raise ClassificationError('invalid UNSUPPORTED result')
        if status == 'INSUFFICIENT_EVIDENCE' and (selected or not result['missing_evidence']):
            raise ClassificationError('invalid INSUFFICIENT_EVIDENCE result')
    return response


def _read_json(path):
    def pairs(items):
        obj = {}
        for k, v in items:
            if k in obj:
                raise ClassificationError('duplicate JSON key')
            obj[k] = v
        return obj
    def reject(value):
        raise ClassificationError('non-finite JSON number')
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'), object_pairs_hook=pairs, parse_constant=reject)
    except (ValueError, OSError, UnicodeError, RecursionError) as exc:
        raise ClassificationError(f'cannot read JSON: {exc}') from exc


def main():
    parser = argparse.ArgumentParser(description='Offline taxonomy classification experiment')
    parser.add_argument('action', choices=('prompt', 'validate'))
    for name in ('taxonomy', 'projection', 'taxonomy-id', 'taxonomy-version', 'taxonomy-hash', 'projection-hash', 'output'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--max-prompt-bytes', type=int)
    parser.add_argument('--response')
    args = parser.parse_args()
    try:
        taxonomy = tax.load_taxonomy(args.taxonomy)
        projection = _read_json(args.projection)
        expected = dict(expected_taxonomy_id=args.taxonomy_id, expected_taxonomy_version=args.taxonomy_version,
                        expected_taxonomy_hash=args.taxonomy_hash, expected_projection_hash=args.projection_hash)
        if args.action == 'prompt':
            result = generate_prompt(taxonomy, projection, max_prompt_bytes=args.max_prompt_bytes, **expected)
        else:
            if not args.response:
                raise ClassificationError('--response is required')
            result = validate_response(_read_json(args.response), taxonomy, projection, **expected)
        Path(args.output).write_text(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2) + '\n', encoding='utf-8')
    except (ClassificationError, tax.TaxonomyError, proj.ProjectionError, OSError, UnicodeError) as exc:
        parser.exit(2, f'error: {exc}\n')


if __name__ == '__main__':
    main()
