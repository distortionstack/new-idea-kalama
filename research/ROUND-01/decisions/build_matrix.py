import csv,json,runpy
from pathlib import Path
from standalone_patch_assist.tests.test_profile_pipeline import synthetic_bundle
from standalone_patch_assist.profile_pipeline import compose_profiled_bundle,write_profiled_outputs,PROFILE_NAMES
root=Path('research/ROUND-01')
catalog=json.loads(Path('research/ENV-02/environment_catalog.json').read_text())
rows=[]
for case in catalog['cases']:
 for profile in PROFILE_NAMES:
  definition=json.loads(Path(f'research_profiles/{profile}/definitions.json').read_text())
  rows.append(dict(case_id=case['case_id'],profile_id=definition['profile_id'],profile_version=definition['version'], evidence_identity=None,decision_status='NOT_ATTEMPTED',research_strategy=None,supported_mechanism=None,reason='No validated case-bound evidence snapshot available at matrix creation.',evidence_references=[],missing_requirements=['validated case-bound evidence'],capability_limitations=['Not assessed without evidence'],generation_readiness='NOT_ASSESSED'))
assert len(rows)==150 and len({(r['case_id'],r['profile_id']) for r in rows})==150
(root/'decision_matrix.json').write_text(json.dumps({'positions':rows},indent=2)+'\n')
with (root/'decision_matrix.csv').open('w',newline='') as f:
 w=csv.DictWriter(f,fieldnames=rows[0].keys()); w.writeheader(); w.writerows({k:json.dumps(v) if isinstance(v,list) else v for k,v in r.items()} for r in rows)
bundle=synthetic_bundle(('package.installed_version','3.1.4'),('package.manager','apk'),('vulnerability.fixed_version','3.1.5'),('component.ecosystem','apk'),('component.version','3.1.4'),('target.os.name','alpine'),('package.repository','main'))
for profile in PROFILE_NAMES:
 result=compose_profiled_bundle(bundle,profile=profile)
 if result.prompt_result:
  output = root/'prompts'/profile
  if not output.exists():
   write_profiled_outputs(output,bundle,result)
  print(profile,result.decision.status,result.prompt_result.readiness)
 else: print(profile,result.decision.status,'no prompt')

runpy.run_path(str(root/'decisions'/'update_historical.py'))
