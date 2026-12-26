"""Versioned human assessment contract, independent of parser observations."""
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path

VERSION = 'viper.e02-human-assessment/v1'
CHECKLIST_PATH = Path(__file__).with_name('e02_checklist.json')
STATES = frozenset(('PASS', 'FAIL', 'NOT_APPLICABLE', 'NOT_RUN', 'ERROR', 'PENDING_REVIEW'))
COMMAND_CHECKS = frozenset(('syntax_correctness', 'command_applicability', 'strategy_compliance', 'target_correctness', 'command_completeness', 'command_necessity', 'failure_handling', 'unintended_changes'))
EXECUTABLE = frozenset(('PATCH_GENERATION', 'CONDITIONAL_PATCH_GENERATION'))


def load_checklist():
    return json.loads(CHECKLIST_PATH.read_bytes())


def checklist_hash(checklist=None):
    data = load_checklist() if checklist is None else checklist
    return sha256(json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')).hexdigest()


def contract_hash():
    return sha256(Path(__file__).read_bytes()).hexdigest()


def new_assessments():
    return {check['id']: [] for check in load_checklist()['checks']}


def validate_assessments(assessments, checklist=None, *, response_status=None, script_present=None):
    checks = load_checklist() if checklist is None else checklist
    ids = {check['id'] for check in checks['checks']}
    if not isinstance(assessments, dict) or set(assessments) != ids:
        raise ValueError('assessments must contain every checklist item exactly once')
    for check_id, reviews in assessments.items():
        if not isinstance(reviews, list) or len(reviews) > 2:
            raise ValueError('at most two reviews per item')
        seen = set()
        for review in reviews:
            if not isinstance(review, dict) or set(review) != {'reviewer_id', 'decision', 'reason', 'evidence_refs', 'timestamp'}:
                raise ValueError('invalid review fields')
            if any(not isinstance(review[k], str) or not review[k].strip() for k in ('reviewer_id', 'decision', 'reason', 'timestamp')):
                raise ValueError('review fields must be nonempty')
            if review['reviewer_id'] in seen or review['decision'] not in STATES:
                raise ValueError('invalid or duplicate reviewer')
            seen.add(review['reviewer_id'])
            refs = review['evidence_refs']
            if not isinstance(refs, list) or any(not isinstance(r, str) or not r.strip() for r in refs):
                raise ValueError('invalid evidence references')
            if review['decision'] in ('PASS', 'FAIL') and not refs:
                raise ValueError('PASS and FAIL require supporting evidence')
            if check_id == 'response_contract' and review['decision'] == 'NOT_APPLICABLE':
                raise ValueError('response contract always applies')
            if check_id in COMMAND_CHECKS and review['decision'] == 'NOT_APPLICABLE' and (response_status not in ('INFORMATION_REQUIRED', 'NO_APPLICABLE_FIX') or script_present is not False):
                raise ValueError('not applicable requires a known non-executable status and no script')
            if check_id in COMMAND_CHECKS and review['decision'] == 'PASS' and response_status in EXECUTABLE and script_present is False:
                raise ValueError('missing required script cannot pass')
            try:
                timestamp = datetime.fromisoformat(review['timestamp'].replace('Z', '+00:00'))
                if timestamp.utcoffset() is None:
                    raise ValueError('timezone required')
            except ValueError as exc:
                raise ValueError('invalid timestamp') from exc
    if len({r['reviewer_id'] for reviews in assessments.values() for r in reviews}) > 2:
        raise ValueError('at most two independent reviewer IDs per record')
    return assessments


def add_review(assessments, check_id, reviewer_id, decision, reason, evidence_refs, timestamp, *, response_status=None, script_present=None):
    result = {key: list(value) for key, value in assessments.items()}
    if check_id not in result:
        raise ValueError('unknown checklist item')
    result[check_id].append({'reviewer_id': reviewer_id, 'decision': decision, 'reason': reason, 'evidence_refs': evidence_refs, 'timestamp': timestamp})
    return validate_assessments(result, response_status=response_status, script_present=script_present)
