"""Record SA requirements and observed local fixtures without asserting runtime state."""
import csv
import hashlib
import json
from pathlib import Path

root = Path('research/ROUND-01')
source = Path('research/VIPER-ENV-PREPARATION/ENV-PREPARATION/environment_mapping.json')
manifest_path = root / 'environment_manifest.json'
manifest = json.loads(manifest_path.read_text())
requirements = {row['case_id']: row for row in json.loads(source.read_text())['cases']}
assert len(requirements) == 30 and len(manifest['cases']) == 30
for case in manifest['cases']:
    case_id = case['case_id']
    spec = requirements[case_id]
    inventory = root / 'evidence' / case_id / 'fixture_inventory.json'
    case['sa_required_evidence'] = spec['required_evidence_from_catalog']
    case['fixture_inventory'] = str(inventory) if inventory.exists() else None
    case['preparation_attempt'] = 'SA mapping reconciled with historical and read-only local image inventory.'
    case['preparation_error'] = None
    if inventory.exists():
        fixture = json.loads(inventory.read_text())
        assert fixture['case_id'] == case_id and fixture['origin'] == 'SYNTHETIC_METADATA_ONLY'
        entries = fixture.get('files', []) or [{'path': fixture['file'], 'sha256': fixture['sha256']}]
        if fixture.get('additional_file'):
            entries.append({'path': fixture['additional_file'], 'sha256': fixture['additional_file_sha256']})
        for entry in entries:
            assert hashlib.sha256((inventory.parent / entry['path']).read_bytes()).hexdigest() == entry['sha256']
        case['fixture_inventory_sha256'] = hashlib.sha256(inventory.read_bytes()).hexdigest()
        case['fixture_observation'] = fixture['observed']
        case['fixture_missing'] = fixture['missing']
        case['preparation_attempt'] += ' Authored and hash-checked benign metadata fixture; no dependency resolution, installation or execution.'
        case['preparation_status'] = 'SYNTHETIC_METADATA_FIXTURE_PARTIAL'
        case['preparation_reason'] = 'Fixture documents authored bytes only; case-specific installed environment and validated case evidence remain unavailable.'
    elif case_id == 'ENV-29':
        case['preparation_attempt'] += ' Existing incomplete synthetic inventory preserved.'
    elif case_id != 'ENV-01':
        case['preparation_attempt'] += ' No case-bound installation or validated snapshot identified.'
    if case_id == 'ENV-13':
        case['preparation_attempt'] += ' Local context acquisition returned PARTIAL; service collect was attempted without a scanner report.'
        case['preparation_error'] = 'EvidenceCollectorService.collect: TypeError: the JSON object must be str, bytes or bytearray, not NoneType; no verified target image or caller-supplied Trivy report is available. See evidence/ENV-13/collection_blocker.md.'
    if case_id in ('ENV-01', 'ENV-23', 'ENV-25'):
        case['preparation_attempt'] += ' Local image tag and ID observed via read-only Docker metadata; contents and lineage not established.'
    if case_id not in ('ENV-01', 'ENV-13') and not case.get('evidence_reference'):
        case['preparation_error'] = 'No validated case-bound EvidenceBundle; required inputs are listed in sa_required_evidence and fixture_missing when applicable.'
manifest['sa_mapping_reference'] = str(source)
manifest['sa_mapping_sha256'] = hashlib.sha256(source.read_bytes()).hexdigest()
manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + '\n')
keys = list(dict.fromkeys(key for case in manifest['cases'] for key in case))
with (root / 'environment_manifest.csv').open('w', newline='') as stream:
    writer = csv.DictWriter(stream, fieldnames=keys)
    writer.writeheader()
    for case in manifest['cases']:
        writer.writerow({key: json.dumps(value, sort_keys=True, ensure_ascii=False) if isinstance(value, (dict, list)) else value for key, value in case.items()})
print('Updated', len(manifest['cases']), 'case records')
