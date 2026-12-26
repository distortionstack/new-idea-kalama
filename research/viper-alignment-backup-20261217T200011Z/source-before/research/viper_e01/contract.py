"""Offline E01 record and checklist validation; no evaluation decisions are made here."""
from datetime import datetime
from hashlib import sha256
from math import isfinite
import json
from pathlib import Path

from standalone_evidence_collector.serialization import canonical_bytes

GROUPS = {'FIX_STRATEGY', 'CONTEXT', 'PROMPT_CONFIG', 'REMEDIATION_VERIFICATION'}
STATES = {'PASS', 'FAIL', 'PENDING_REVIEW', 'NOT_APPLICABLE', 'NOT_RUN', 'ERROR'}
COSTS = {'information_requirements', 'token_consumption', 'processing_time', 'monetary_cost', 'human_effort', 'retry_count'}
COUNT_COSTS = {'information_requirements', 'token_consumption', 'retry_count'}


def obj(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys.split()):
        raise ValueError('invalid fields: ' + keys)


def text(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError('expected nonempty text')


def texts(value):
    if not isinstance(value, list):
        raise ValueError('expected list')
    for item in value:
        text(item)


def optional(value):
    if value is not None:
        text(value)


def checklist_digest(config):
    validate_checklist(config)
    return sha256(canonical_bytes(config)).hexdigest()


def validate_checklist(config):
    obj(config, 'version checks')
    text(config['version'])
    if not isinstance(config['checks'], list) or not config['checks']:
        raise ValueError('checks required')
    ids = set()
    for check in config['checks']:
        obj(check, 'id group description acceptance_criteria expected_result')
        text(check['id']); text(check['description']); text(check['group'])
        optional(check['acceptance_criteria']); optional(check['expected_result'])
        if check['group'] not in GROUPS or check['id'] in ids:
            raise ValueError('invalid group or duplicate check')
        ids.add(check['id'])
    return config


def validate_record(record, config):
    digest = checklist_digest(config)
    obj(record, 'version origin experiment_id run_id definition_id definition_version profile_id model_id model_config_ref checklist_version checklist_sha256 case quality cost')
    for key in ('version', 'origin', 'experiment_id', 'run_id', 'definition_id', 'definition_version', 'profile_id', 'model_id', 'model_config_ref', 'checklist_version', 'checklist_sha256'):
        text(record[key])
    if record['version'] != '2':
        raise ValueError('unsupported record version')
    if record['origin'] not in ('SYNTHETIC', 'RESEARCH'):
        raise ValueError('invalid data origin')
    if record['checklist_version'] != config['version'] or record['checklist_sha256'] != digest:
        raise ValueError('checklist identity mismatch')
    case = record['case']
    obj(case, 'id environment_id snapshot_ref target_component target_vulnerability remediation_objective evidence_refs verification_criteria related_components')
    for key in ('id', 'environment_id', 'snapshot_ref', 'target_component', 'target_vulnerability', 'remediation_objective'):
        text(case[key])
    for key in ('evidence_refs', 'verification_criteria', 'related_components'):
        texts(case[key])
    checks = {c['id']: c for c in config['checks']}
    if not isinstance(record['quality'], list) or not isinstance(record['cost'], list):
        raise ValueError('quality and cost must be lists')
    seen = set()
    for item in record['quality']:
        obj(item, 'check_id observation evidence_refs rationale missing_evidence limitations verification_method review_status reviews')
        cid = item['check_id']; text(cid)
        if cid not in checks or cid in seen:
            raise ValueError('unknown or duplicate check')
        seen.add(cid)
        obs = item['observation']
        obj(obs, 'source state result')
        text(obs['source']); text(obs['state']); text(item['review_status'])
        if obs['source'] not in ('MODEL_ASSERTION', 'AUTOMATIC_OBSERVATION', 'NONE'):
            raise ValueError('invalid observation source')
        if obs['state'] == 'OBSERVED':
            if obs['source'] == 'NONE':
                raise ValueError('observation requires a source')
            text(obs['result'])
        elif obs['state'] in ('NOT_RUN', 'ERROR'):
            if obs['result'] is not None or (obs['state'] == 'NOT_RUN' and obs['source'] != 'NONE'):
                raise ValueError('invalid missing observation')
        else:
            raise ValueError('invalid observation state')
        optional(item['rationale']); optional(item['verification_method'])
        for key in ('evidence_refs', 'missing_evidence', 'limitations'):
            texts(item[key])
        if not isinstance(item['reviews'], list) or len(item['reviews']) > 2:
            raise ValueError('at most two independent reviews')
        reviewers = set()
        for review in item['reviews']:
            obj(review, 'reviewer_id decision reason timestamp')
            text(review['reviewer_id']); text(review['reason']); text(review['timestamp']); text(review['decision'])
            if review['reviewer_id'] in reviewers or review['decision'] not in STATES:
                raise ValueError('invalid or duplicate reviewer')
            if obs['state'] != 'OBSERVED' and review['decision'] in ('PASS', 'FAIL'):
                raise ValueError('PASS or FAIL requires an observation')
            reviewers.add(review['reviewer_id'])
            try:
                timestamp = datetime.fromisoformat(review['timestamp'].replace('Z', '+00:00'))
                if timestamp.tzinfo is None or timestamp.utcoffset() is None:
                    raise ValueError('timezone required')
            except ValueError as exc:
                raise ValueError('invalid review timestamp') from exc
        if item['review_status'] == 'NOT_RUN':
            if obs['state'] != 'NOT_RUN' or item['reviews']:
                raise ValueError('unrun review cannot have observations or reviews')
        elif item['review_status'] == 'ERROR':
            if obs['state'] != 'ERROR':
                raise ValueError('review error requires observation error')
        elif item['review_status'] != 'PENDING_REVIEW':
            raise ValueError('review status cannot assert an aggregate decision')
    if seen != set(checks):
        raise ValueError('every configured check must be represented')
    units = json.loads(Path(__file__).with_name('cost_units.json').read_text(encoding='utf-8'))
    obj(units, ' '.join(COSTS))
    for choices in units.values():
        texts(choices)
        if not choices:
            raise ValueError('cost units must not be empty')
    measurement_ids = set()
    for cost in record['cost']:
        obj(cost, 'id kind state value unit provenance evidence_refs')
        for key in ('id', 'kind', 'state', 'unit', 'provenance'):
            text(cost[key])
        if cost['id'] in measurement_ids or cost['kind'] not in COSTS:
            raise ValueError('invalid or duplicate measurement')
        if cost['unit'] not in units[cost['kind']]:
            raise ValueError('unrecognized or incompatible cost unit')
        measurement_ids.add(cost['id'])
        value = cost['value']
        if cost['state'] == 'AVAILABLE':
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not isfinite(value) or value < 0:
                raise ValueError('invalid cost measurement')
            if cost['kind'] in COUNT_COSTS and not isinstance(value, int):
                raise ValueError('count measurement must be an integer')
        elif cost['state'] != 'UNAVAILABLE' or value is not None:
            raise ValueError('invalid unavailable measurement')
        texts(cost['evidence_refs'])
    return record
