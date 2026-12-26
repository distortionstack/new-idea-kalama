"""Versioned offline researcher workflow; never executes a patch proposal."""
import argparse
import hashlib
import json
from pathlib import Path
from jsonschema import Draft202012Validator

from research.viper_e01 import e02_contract as rubric
from research.viper_e01.e03_static import assess_static
from research.viper_e01.e04_stats import aggregate, export_json_csv, historical_packet
from research.viper_e01.patch_generation import build_packet
from standalone_patch_assist.response_contracts import parse_compact_response

VERSION = 'viper.e05-record/v1'
SCHEMA = Path(__file__).with_name('e05_record.schema.json')
DIMENSIONS = ('experiment', 'module_profile', 'fix_strategy_id', 'fix_strategy_version', 'context_id', 'context_version', 'prompt_config_id', 'prompt_config_version', 'model', 'test_case', 'prompt_revision')
EXTERNAL = {'input_tokens': 'tokens', 'output_tokens': 'tokens', 'processing_seconds': 'seconds', 'retry_count': 'count'}


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save_new(path, obj):
    with Path(path).open('x', encoding='utf-8') as stream:
        json.dump(obj, stream, indent=2, ensure_ascii=False)
        stream.write('\n')


def _dimensions(gen, legacy, model, revision, experiment, test_case):
    path = Path(gen) / 'module_manifest.json'
    manifest = json.loads(path.read_bytes()) if path.exists() else {}
    result = {k: 'UNKNOWN' for k in DIMENSIONS}
    result.update(experiment=experiment, module_profile=manifest.get('modules_sha256', legacy['profile_id']), model=model, test_case=test_case, prompt_revision=revision)
    for item in manifest.get('module_configuration', {}).get('modules', []):
        prefix = {'FIX_STRATEGY': 'fix_strategy', 'CONTEXT': 'context', 'PROMPT_CONFIG': 'prompt_config'}.get(item.get('kind'))
        if prefix:
            result[prefix + '_id'] = item.get('id', 'UNKNOWN')
            result[prefix + '_version'] = item.get('version', 'UNKNOWN')
    return result


def create_packet(generation, output, response=None, *, original_raw=None, kind='RAW', origin='RESEARCH', model='UNKNOWN', revision='UNKNOWN', normalization_provenance=None, experiment='UNKNOWN', test_case='UNKNOWN', run_id=None):
    output, generation = Path(output), Path(generation)
    if output.exists(): raise FileExistsError(output)
    if origin not in ('RESEARCH', 'SYNTHETIC') or kind not in ('RAW', 'NORMALIZED'): raise ValueError('invalid origin or assessment kind')
    if kind == 'NORMALIZED' and (not response or not original_raw or not normalization_provenance or not normalization_provenance.strip()): raise ValueError('normalized assessment requires normalized response, raw response and provenance')
    if kind == 'RAW' and (original_raw or normalization_provenance): raise ValueError('normalization details only apply to normalized assessment')
    build_packet(generation, output / 'e01', response_path=response, model_id=model, origin=origin, include_deprecated_costs=False, provenance={'assessment_kind': kind, 'origin': origin})
    legacy = json.loads((output/'e01/record.json').read_bytes())
    if run_id is not None and (not isinstance(run_id, str) or not run_id.strip()): raise ValueError('run_id must be nonempty')
    automatic = json.loads((output/'e01/response_assessment.json').read_bytes())
    raw = Path(original_raw if kind == 'NORMALIZED' else response).read_bytes() if response else None
    if raw is not None: (output/'original_raw.txt').write_bytes(raw)
    parsed = None
    if automatic['parsed']:
        parsed = parse_compact_response(Path(response).read_text(encoding='utf-8'))
    metadata = parsed['metadata'] if parsed else {}
    script = parsed['script'] if parsed else None
    contract = json.loads((output/'e01/contract_configuration.json').read_bytes())
    static = assess_static(metadata, script, contract, parsed=bool(parsed))
    (output/'static_assessment.json').write_text(json.dumps(static, indent=2, ensure_ascii=False)+'\n', encoding='utf-8')
    (output/'checklist.json').write_text(json.dumps(rubric.load_checklist(), indent=2, ensure_ascii=False)+'\n', encoding='utf-8')
    record = {'version': VERSION, 'schema_sha256': digest(SCHEMA), 'contract_version': rubric.VERSION, 'contract_sha256': rubric.contract_hash(), 'checklist_version': rubric.load_checklist()['version'], 'checklist_sha256': rubric.checklist_hash(),
              'origin': origin, 'assessment_kind': kind, 'dimensions': _dimensions(generation, legacy, model, revision, experiment, test_case),
              'artifacts': {'prompt_sha256': digest(output/'e01/final_prompt.txt'), 'response_sha256': digest(output/'e01/raw_response.txt') if response else None, 'original_raw_sha256': digest(output/'original_raw.txt') if raw is not None else None, 'e01_bindings_sha256': digest(output/'e01/bindings.json'), 'static_sha256': digest(output/'static_assessment.json')},
              'normalization_provenance': normalization_provenance, 'response_status': metadata.get('status'), 'script_present': bool(script and script.strip()) if parsed else None,
              'automatic': automatic, 'static': static, 'human_assessments': rubric.new_assessments(), 'external_efficiency': {}}
    record['dimensions']['run_id'] = run_id or legacy['run_id']
    save_new(output/'evaluation_record.json', record)
    return output


def verify_record(record, packet):
    packet = Path(packet)
    Draft202012Validator(json.loads(SCHEMA.read_bytes())).validate(record)
    if record['schema_sha256'] != digest(SCHEMA): raise ValueError('record schema hash mismatch')
    if record['version'] != VERSION or record['contract_version'] != rubric.VERSION or record['contract_sha256'] != rubric.contract_hash(): raise ValueError('contract version or hash mismatch')
    checklist = json.loads((packet/'checklist.json').read_bytes())
    if record['checklist_version'] != checklist['version'] or record['checklist_sha256'] != rubric.checklist_hash(checklist): raise ValueError('checklist identity mismatch')
    bindings = packet/'e01/bindings.json'
    if digest(bindings) != record['artifacts']['e01_bindings_sha256']: raise ValueError('packet bindings mismatch')
    for name, expected in json.loads(bindings.read_bytes()).items():
        if digest(packet/'e01'/name) != expected: raise ValueError('packet artifact mismatch: '+name)
    if record['automatic'] != json.loads((packet/'e01/response_assessment.json').read_bytes()): raise ValueError('automatic assessment mismatch')
    if digest(packet/'static_assessment.json') != record['artifacts']['static_sha256'] or record['static'] != json.loads((packet/'static_assessment.json').read_bytes()): raise ValueError('static assessment mismatch')
    if record['origin'] != json.loads((packet/'e01/record.json').read_bytes())['origin']: raise ValueError('origin mismatch')
    if record['assessment_kind'] not in ('RAW', 'NORMALIZED'): raise ValueError('invalid assessment kind')
    if digest(packet/'e01/final_prompt.txt') != record['artifacts']['prompt_sha256']: raise ValueError('prompt mismatch')
    for key, path in [('response_sha256', packet/'e01/raw_response.txt'), ('original_raw_sha256', packet/'original_raw.txt')]:
        if record['artifacts'][key] is not None and digest(path) != record['artifacts'][key]: raise ValueError('response mismatch')
    if record['assessment_kind'] == 'RAW' and record['artifacts']['response_sha256'] != record['artifacts']['original_raw_sha256']: raise ValueError('raw response mismatch')
    if record['assessment_kind'] == 'NORMALIZED' and not record['artifacts']['original_raw_sha256']: raise ValueError('normalized assessment requires raw response')
    if record['assessment_kind'] == 'NORMALIZED' and not (record['normalization_provenance'] or '').strip(): raise ValueError('normalization provenance required')
    if record['assessment_kind'] == 'RAW' and record['normalization_provenance'] is not None: raise ValueError('raw assessment cannot have normalization provenance')
    metadata_path, script_path = packet/'e01/metadata.json', packet/'e01/script_proposal.txt'
    expected_status = json.loads(metadata_path.read_bytes()).get('status') if metadata_path.exists() else None
    expected_script = bool(script_path.read_text().strip()) if script_path.exists() else (False if metadata_path.exists() else None)
    if record['response_status'] != expected_status or record['script_present'] != expected_script: raise ValueError('parsed response details mismatch')
    rubric.validate_assessments(record['human_assessments'], checklist, response_status=record['response_status'], script_present=record['script_present'])
    if any(r['decision'] == 'PASS' for r in record['human_assessments']['response_contract']) and not (record['automatic'].get('validation') or {}).get('valid'):
        raise ValueError('response contract cannot pass without a valid deterministic result')
    return record


def statistics_input(record, packet):
    verify_record(record, packet)
    packet = Path(packet)
    auto = record['automatic']
    efficiency = {'prompt_bytes': (packet/'e01/final_prompt.txt').stat().st_size, 'response_bytes': (packet/'e01/raw_response.txt').stat().st_size if auto['received'] else None}
    for name, measurement in record['external_efficiency'].items():
        if name not in EXTERNAL or measurement['unit'] != EXTERNAL[name] or not measurement['method'].strip() or not measurement['provenance'].strip() or digest(measurement['evidence_path']) != measurement['evidence_sha256']: raise ValueError('invalid efficiency provenance')
        efficiency[name] = measurement['value']
    return {'origin': record['origin'], 'assessment_kind': record['assessment_kind'], 'checklist_version': record['checklist_version'], 'run_id': record['dimensions'].get('run_id') or json.loads((packet/'e01/record.json').read_bytes())['run_id'], 'dimensions': record['dimensions'], 'received': auto['received'], 'parsed': auto['parsed'], 'valid': auto['validation']['valid'] if auto['validation'] else None,
            'reviews': {key: {r['reviewer_id']: r['decision'] for r in reviews} for key, reviews in record['human_assessments'].items()}, 'efficiency': efficiency}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    p = sub.add_parser('import-response'); p.add_argument('--generation-dir', required=True); p.add_argument('--output-dir', required=True); p.add_argument('--response'); p.add_argument('--original-raw'); p.add_argument('--normalization-provenance'); p.add_argument('--kind', choices=('RAW','NORMALIZED'), default='RAW'); p.add_argument('--origin', choices=('RESEARCH','SYNTHETIC'), required=True); p.add_argument('--model', default='UNKNOWN'); p.add_argument('--prompt-revision', default='UNKNOWN'); p.add_argument('--experiment', default='UNKNOWN'); p.add_argument('--test-case', default='UNKNOWN'); p.add_argument('--run-id')
    p = sub.add_parser('review'); p.add_argument('--packet', required=True); p.add_argument('--record', required=True); p.add_argument('--output', required=True); p.add_argument('--check', required=True); p.add_argument('--reviewer', required=True); p.add_argument('--decision', choices=sorted(rubric.STATES), required=True); p.add_argument('--reason', required=True); p.add_argument('--evidence', action='append', default=[]); p.add_argument('--timestamp', required=True)
    p = sub.add_parser('efficiency'); p.add_argument('--packet', required=True); p.add_argument('--record', required=True); p.add_argument('--output', required=True); p.add_argument('--kind', choices=sorted(EXTERNAL), required=True); p.add_argument('--value', type=float, required=True); p.add_argument('--method', required=True); p.add_argument('--provenance', required=True); p.add_argument('--evidence-file', required=True)
    p = sub.add_parser('stats'); p.add_argument('--input', action='append', default=[], help='packet-dir:record-path'); p.add_argument('--historical', action='append', default=[], help='E01 packet directory'); p.add_argument('--historical-kind', choices=('RAW','NORMALIZED')); p.add_argument('--group-by', action='append', default=[]); p.add_argument('--json', required=True); p.add_argument('--csv', required=True)
    args = parser.parse_args()
    if args.action == 'import-response':
        create_packet(args.generation_dir, args.output_dir, args.response, original_raw=args.original_raw, kind=args.kind, origin=args.origin, model=args.model, revision=args.prompt_revision, normalization_provenance=args.normalization_provenance, experiment=args.experiment, test_case=args.test_case, run_id=args.run_id)
    elif args.action in ('review','efficiency'):
        record = verify_record(json.loads(Path(args.record).read_bytes()), args.packet)
        if args.action == 'review':
            record['human_assessments'] = rubric.add_review(record['human_assessments'], args.check, args.reviewer, args.decision, args.reason, args.evidence, args.timestamp, response_status=record['response_status'], script_present=record['script_present'])
            verify_record(record, args.packet)
        else:
            if args.kind in record['external_efficiency']: raise ValueError('measurement already recorded')
            value = args.value
            if args.kind != 'processing_seconds':
                if not value.is_integer(): raise ValueError('count must be integer')
                value = int(value)
            record['external_efficiency'][args.kind] = {'value':value, 'unit':EXTERNAL[args.kind], 'method':args.method, 'provenance':args.provenance, 'evidence_path':str(Path(args.evidence_file).resolve()), 'evidence_sha256':digest(args.evidence_file)}
            aggregate([statistics_input(record, args.packet)])
        save_new(args.output, record)
    else:
        inputs = []
        for pair in args.input:
            packet, sep, path = pair.partition(':')
            if not sep: raise ValueError('input must be packet-dir:record-path')
            inputs.append(statistics_input(json.loads(Path(path).read_bytes()), packet))
        if args.historical and not args.historical_kind: raise ValueError('historical assessment kind must be explicit')
        for path in args.historical:
            packet = Path(path)
            for name, expected in json.loads((packet/'bindings.json').read_bytes()).items():
                if digest(packet/name) != expected: raise ValueError('historical packet artifact mismatch: '+name)
            inputs.append(historical_packet(packet, args.historical_kind))
        if not inputs: raise ValueError('at least one input required')
        results = aggregate(inputs, args.group_by)
        if Path(args.json).exists() or Path(args.csv).exists(): raise FileExistsError('export path already exists')
        export_json_csv(results, args.json, args.csv)


if __name__ == '__main__':
    main()
