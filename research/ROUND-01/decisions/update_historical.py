import json,csv,hashlib
from pathlib import Path
from standalone_patch_assist.profile_pipeline import compose_profiled_bundle,PROFILE_NAMES
root=Path('research/ROUND-01'); path=Path('research/experiments/EXP-01-20261218/test_cases/evidence_bundle.json'); bundle=json.loads(path.read_text()); obj=json.loads((root/'decision_matrix.json').read_text())
for profile in PROFILE_NAMES:
 result=compose_profiled_bundle(bundle,profile=profile)
 assert result.decision.to_dict()==compose_profiled_bundle(bundle,profile=profile).decision.to_dict()
 d=result.decision.to_dict(); name=f'ENV-01-{profile}.json'; (root/'decisions'/name).write_text(json.dumps({'decision':d,'manifest':result.manifest,'evidence_path':str(path),'evidence_file_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'scope':'Historical evidence only; current environment identity and freshness are unverified. No prompt artifact retained.'},indent=2)+'\n')
 row=next(r for r in obj['positions'] if r['case_id']=='ENV-01' and r['profile_id']==d['profile_id'])
 row.update(evidence_identity=str(path),decision_status=d['status'],research_strategy=d['research_strategy_id'],supported_mechanism=d['execution_mechanism_id'],reason=d['reason'],evidence_references=list(d['evidence_references']),missing_requirements=list(d['missing_requirements']),capability_limitations=['Historical evidence; current environment and freshness unverified'],generation_readiness=result.manifest['generation_readiness'],decision_artifact=f'decisions/{name}')
for row in obj['positions']: row.setdefault('decision_artifact',None)
(root/'decision_matrix.json').write_text(json.dumps(obj,indent=2)+'\n')
with (root/'decision_matrix.csv').open('w',newline='') as f:
 w=csv.DictWriter(f,fieldnames=obj['positions'][0].keys()); w.writeheader(); w.writerows({k:json.dumps(v,sort_keys=True) if isinstance(v,(list,dict)) else v for k,v in r.items()} for r in obj['positions'])
