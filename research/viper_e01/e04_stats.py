"""Descriptive E04 statistics; no inference of missing measurements or human decisions."""
import csv
import json
import math
from collections import Counter, defaultdict
from pathlib import Path
from statistics import mean, median

STATES = ('PASS', 'FAIL', 'NOT_APPLICABLE', 'PENDING_REVIEW', 'NOT_RUN', 'ERROR')
STATISTICS_VERSION = 'viper.e04-statistics/v2'
DIMENSIONS = ('experiment', 'module_profile', 'fix_strategy_id', 'fix_strategy_version', 'context_id', 'context_version', 'prompt_config_id', 'prompt_config_version', 'model', 'test_case', 'prompt_revision')
COMMANDS = ('syntax_correctness', 'command_applicability', 'strategy_compliance', 'target_correctness', 'command_completeness', 'command_necessity', 'failure_handling', 'unintended_changes')
EFFICIENCY = ('prompt_bytes', 'response_bytes', 'input_tokens', 'output_tokens', 'processing_seconds', 'retry_count')


def _rate(numerator, denominator):
    return {'numerator': numerator, 'denominator': denominator, 'samples': denominator,
            'value': numerator / denominator if denominator else None}


def aggregate(runs, group_by=()):
    """Aggregate homogeneous origin and assessment kind, optionally grouping known dimensions."""
    runs = list(runs)
    if any(d not in DIMENSIONS for d in group_by) or len(set(group_by)) != len(group_by):
        raise ValueError('invalid grouping dimensions')
    if any(r.get('origin') not in ('RESEARCH', 'SYNTHETIC') or r.get('assessment_kind') not in ('RAW', 'NORMALIZED') for r in runs):
        raise ValueError('origin and assessment kind required')
    if len({r['origin'] for r in runs}) > 1 or len({r['assessment_kind'] for r in runs}) > 1:
        raise ValueError('cannot mix origins or assessment kinds')
    if len({r.get('checklist_version') for r in runs}) > 1:
        raise ValueError('cannot mix checklist versions')
    identities = set()
    for run in runs:
        run_id = run.get('run_id')
        experiment = run.get('dimensions', {}).get('experiment') or 'UNKNOWN'
        if not isinstance(run_id, str) or not run_id.strip() or not isinstance(experiment, str):
            raise ValueError('nonempty run_id and experiment required')
        identity = (experiment, run_id)
        if identity in identities:
            raise ValueError('duplicate run identity')
        identities.add(identity)
    groups = defaultdict(list)
    for run in runs:
        for key in ('received', 'parsed', 'valid'):
            if run.get(key) is not None and not isinstance(run[key], bool):
                raise ValueError('status must be boolean or null')
        if run.get('parsed') is True and run.get('received') is not True or run.get('valid') is not None and run.get('parsed') is not True:
            raise ValueError('inconsistent response status')
        if run.get('received') is True and run.get('parsed') is None or run.get('received') is not True and run.get('parsed') is not None:
            raise ValueError('parse status must reflect response availability')
        for k, value in run.get('efficiency', {}).items():
            if k not in EFFICIENCY or value is not None and (isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0):
                raise ValueError('invalid efficiency measurement')
            if value is not None and k != 'processing_seconds' and not isinstance(value, int):
                raise ValueError('count measurement must be an integer')
        groups[tuple(run.get('dimensions', {}).get(d) or 'UNKNOWN' for d in group_by)].append(run)
    if not runs and not group_by:
        groups[()] = []
    result = []
    for key, items in groups.items():
        received = sum(r.get('received') is True for r in items)
        parsed = sum(r.get('parsed') is True for r in items)
        validated = sum(r.get('valid') is not None for r in items)
        valid = sum(r.get('valid') is True for r in items)
        counts = defaultdict(Counter); check_counts = defaultdict(Counter); all_checks = set()
        paired = matching = reviewed = unreviewed = expected = 0
        for run in items:
            reviews = run.get('reviews', {})
            expected_ids = run.get('expected_check_ids')
            if expected_ids is None:
                if run.get('checklist_version') in ('e02-checklist/v1', 'e02-checklist/v2') or not reviews:
                    expected_ids = [x['id'] for x in json.loads(Path(__file__).with_name('e02_checklist.json').read_text())['checks']]
                else:
                    expected_ids = list(reviews)
            if not isinstance(expected_ids, list) or len(set(expected_ids)) != len(expected_ids) or not set(reviews).issubset(expected_ids):
                raise ValueError('invalid expected checks')
            for check in expected_ids:
                all_checks.add(check)
                reviewers = reviews.get(check, {})
                if not isinstance(reviewers, dict) or len(reviewers) > 2:
                    raise ValueError('invalid reviews')
                expected += 1
                if not reviewers: unreviewed += 1
                decisions = list(reviewers.values())
                if any(d not in STATES for d in decisions): raise ValueError('invalid decision')
                if any(d in STATES[:3] for d in decisions): reviewed += 1
                if len(decisions) == 2 and all(d in STATES[:3] for d in decisions):
                    paired += 1
                    matching += decisions[0] == decisions[1]
                for reviewer, decision in reviewers.items():
                    counts[reviewer][decision] += 1
                    check_counts[(reviewer, check)][decision] += 1
        efficiency = {}
        for name in EFFICIENCY:
            vals = [r.get('efficiency', {}).get(name) for r in items]
            vals = [x for x in vals if x is not None]
            efficiency[name] = {'values': vals, 'samples': len(vals), 'numerator': sum(vals) if vals else None,
                                'denominator': len(vals), 'mean': mean(vals) if vals else None}
            if name == 'processing_seconds': efficiency[name]['median'] = median(vals) if vals else None
        result.append({'statistics_version': STATISTICS_VERSION, 'group': dict(zip(group_by, key)), 'total_runs': len(items),
            'response_rate': _rate(received, len(items)), 'parsing_success_rate': _rate(parsed, received),
            'contract_compliance_rate': _rate(valid, received), 'validator_pass_rate': _rate(valid, validated),
            'reviewer_agreement_rate': _rate(matching, paired), 'evaluation_coverage': _rate(paired, expected),
            'reviewed_checks': reviewed, 'pending_checks': expected-paired, 'unreviewed_checks': unreviewed,
            'differing_checks': paired-matching,
            'reviewers': {reviewer: {'counts': {s: c[s] for s in STATES}, 'checklist_pass_rate': _rate(c['PASS'], c['PASS']+c['FAIL']), 'checklist_fail_rate': _rate(c['FAIL'], c['PASS']+c['FAIL'])} for reviewer, c in counts.items()},
            'checklist_by_reviewer': {reviewer: {check: {'counts': {s: check_counts[(reviewer, check)][s] for s in STATES}, 'pass_rate': _rate(check_counts[(reviewer, check)]['PASS'], check_counts[(reviewer, check)]['PASS']+check_counts[(reviewer, check)]['FAIL']), 'fail_rate': _rate(check_counts[(reviewer, check)]['FAIL'], check_counts[(reviewer, check)]['PASS']+check_counts[(reviewer, check)]['FAIL'])} for check in sorted(all_checks)} for reviewer in counts},
            'command_quality': {reviewer: {check: {'counts': {s: check_counts[(reviewer, check)][s] for s in STATES}, 'pass_rate': _rate(check_counts[(reviewer, check)]['PASS'], check_counts[(reviewer, check)]['PASS']+check_counts[(reviewer, check)]['FAIL'])} for check in COMMANDS} for reviewer in counts},
            'efficiency': efficiency})
    return result


def historical_packet(path, assessment_kind='RAW'):
    """Read legacy E01 without rewriting it; provenance for absent values stays unknown."""
    path = Path(path)
    record = json.loads((path / 'record.json').read_text())
    assessment = json.loads((path / 'response_assessment.json').read_text())
    prompt = path / 'final_prompt.txt'; response = path / 'raw_response.txt'
    return {'origin': record['origin'], 'assessment_kind': assessment_kind, 'checklist_version': record['checklist_version'], 'run_id': record['run_id'],
            'dimensions': {'experiment': record['experiment_id'], 'module_profile': record['profile_id'], 'model': record['model_id'], 'test_case': record['case']['id']},
            'received': assessment['received'], 'parsed': assessment['parsed'],
            'valid': assessment['validation']['valid'] if assessment.get('validation') else None,
            'reviews': {q['check_id']: {x['reviewer_id']: x['decision'] for x in q['reviews']} for q in record['quality']},
            'efficiency': {'prompt_bytes': prompt.stat().st_size if prompt.exists() else None, 'response_bytes': response.stat().st_size if response.exists() else None}}


def export_json_csv(results, json_path, csv_path):
    """Export the same results as JSON and losslessly flattened CSV rows."""
    json_path, csv_path = Path(json_path), Path(csv_path)
    if json_path == csv_path or json_path.exists() or csv_path.exists():
        raise FileExistsError('export path already exists')
    with json_path.open('x', encoding='utf-8') as f:
        f.write(json.dumps(results, indent=2, ensure_ascii=False) + '\n')
    with csv_path.open('x', newline='', encoding='utf-8') as f:
        writer = csv.writer(f); writer.writerow(('group_index', 'field', 'value_json'))
        def emit(index, prefix, value):
            if isinstance(value, dict):
                for k, v in value.items(): emit(index, f'{prefix}.{k}' if prefix else k, v)
            else: writer.writerow((index, prefix, json.dumps(value, ensure_ascii=False)))
        for index, item in enumerate(results): emit(index, '', item)
