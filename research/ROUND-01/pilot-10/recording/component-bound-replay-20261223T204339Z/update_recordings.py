import csv, hashlib, json
from pathlib import Path
ROOT=Path.cwd(); PILOT=ROOT/'research/ROUND-01/pilot-10'; RUN_ID='component-bound-replay-20261223T204339Z'
RUN=PILOT/'recording'/RUN_ID
summary=json.loads((RUN/'run_summary.json').read_text())
inputs={x['case_id']:x for x in json.loads((PILOT/'case_inputs.json').read_text())}
exp_path=PILOT/'recording/experiment.json'; exp=json.loads(exp_path.read_text())
old_latest_by_case={c['case_id']:c.get('latest_run',{}) for c in exp['cases']}
for case_result in summary['cases']:
    cid=case_result['case_id']; entry=next(c for c in exp['cases'] if c['case_id']==cid)
    previous=old_latest_by_case[cid]
    prior=entry.setdefault('prior_runs',[])
    if previous.get('run_id') and not any(x.get('run_id')==previous['run_id'] for x in prior):
        prior.append({'run_id':previous['run_id'],'run_kind':previous.get('run_kind'),'archived_in':f'research/ROUND-01/pilot-10/recording/{RUN_ID}/source_snapshot/experiment.json','note':'Previous latest_run preserved in pre-overwrite snapshot.'})
    active=[]
    for p in case_result['profiles']:
        pdir=p['output_dir']; dfile=ROOT/pdir/'decision_result.json'; rfile=ROOT/pdir/'readiness.json'
        decision=json.loads(dfile.read_text()) if dfile.is_file() else ({'profile_id':'universal','status':'UNIVERSAL','research_strategy_id':'UNIVERSAL_STRATEGY','reason':p['reason'],'evidence_references':[]} if p['profile_id']=='universal' and p['decision_status']=='UNIVERSAL' else None)
        readiness=json.loads(rfile.read_text()) if rfile.is_file() else {'status':p['readiness'],'ready':False,'missing':p['missing_evidence']}
        active.append({'profile_id':p['profile_id'],'decision':decision,'decision_status':p['decision_status'],'strategy':p['strategy'],'reason':p['reason'],'missing_evidence':p['missing_evidence'],'evidence_references':decision.get('evidence_references',[]) if decision else [],'component_binding_status':p['component_binding_status'],'readiness':readiness,'generation_readiness':p['readiness'],'prompt_artifact':p['prompt_path'],'prompt_ready':p['prompt_ready'],'profile_cli_exit_code':p['exit_code'],'profile_run_dir':pdir,'opencode_status':'NOT_INVOKED','patch_status':'NOT_RUN','after_scan_status':'NOT_RUN'})
    prompt_count=sum(p['prompt_ready'] for p in case_result['profiles'])
    case_dir=f'research/ROUND-01/pilot-10/{cid}/{RUN_ID}'
    entry['latest_evidence_bundle']=case_result['bundle']['path']; entry['latest_evidence_sha256']=case_result['bundle']['sha256']
    entry['profiles']=active
    entry['latest_run']={'run_id':RUN_ID,'run_kind':'COMPONENT_BOUND_ACTIVE_PROFILE_AND_UNIVERSAL_REPLAY','replay_source_bundle':case_result['bundle']['path'],'bundle_id':case_result['bundle']['bundle_id'],'bundle_sha256':case_result['bundle']['sha256'],'component_binding_status':case_result['component_binding_status'],'profiles':active,'prompt_count':prompt_count,'opencode_invoked':False,'patch_attempts':0,'patch_successes':0,'llm_response_artifact':case_result['llm_response_artifact'],'run_summary_artifact':f'research/ROUND-01/pilot-10/recording/{RUN_ID}/run_summary.json','case_result_artifact':f'{case_dir}/case_result.json','run_directory':case_dir}
exp_path.write_text(json.dumps(exp,ensure_ascii=False,indent=2)+'\n')

matrix_path=PILOT/'matrix.json'; matrix=json.loads(matrix_path.read_text())
old_positions=matrix.get('positions',[])
history=matrix.setdefault('historical_positions',[]); history.extend(old_positions)
positions=[]
for case_result in summary['cases']:
    for p in case_result['profiles']:
        dfile=ROOT/p['output_dir']/'decision_result.json'
        decision=json.loads(dfile.read_text()) if dfile.is_file() else None
        refs=decision.get('evidence_references',[]) if decision else []
        positions.append({'case_id':case_result['case_id'],'profile_id':p['profile_id'],'latest_run_id':RUN_ID,'evidence_identity':case_result['bundle']['path'],'bundle_id':case_result['bundle']['bundle_id'],'bundle_sha256':case_result['bundle']['sha256'],'component_binding_status':p['component_binding_status'],'component_name':case_result['case_input']['component'],'vulnerability_id':case_result['case_input']['cve'],'decision_status':p['decision_status'],'research_strategy':p['strategy'],'reason':p['reason'],'evidence_references':refs,'missing_requirements':p['missing_evidence'],'generation_readiness':p['readiness'],'pilot_prompt_artifact':p['prompt_path'],'response_source':None,'response_validation':'NOT_RUN','empirical_verification':'NOT_RUN','run_directory':p['output_dir']})
matrix['case_selection']='Latest component-bound replay; inactive Ponta and Death profiles are excluded; Zero-Shot remains a separate emergency generator.'
matrix['positions']=positions
matrix_path.write_text(json.dumps(matrix,ensure_ascii=False,indent=2)+'\n')

csv_path=PILOT/'recording/matrix.csv'
headers=['Case','Profile ID','Run ID','Decision','Strategy','Readiness','Prompt','OpenCode','Patch','After-scan','Component binding','Blocker','Evidence']
with csv_path.open('w',newline='',encoding='utf-8') as f:
    writer=csv.DictWriter(f,fieldnames=headers); writer.writeheader()
    for c in summary['cases']:
        for p in c['profiles']:
            writer.writerow({'Case':c['case_id'],'Profile ID':p['profile_id'],'Run ID':RUN_ID,'Decision':p['decision_status'],'Strategy':p['strategy'] or '', 'Readiness':p['readiness'],'Prompt':'yes' if p['prompt_ready'] else 'no','OpenCode':'NOT_INVOKED','Patch':'NOT_RUN','After-scan':'NOT_RUN','Component binding':p['component_binding_status'],'Blocker':p['reason'],'Evidence':f"{c['bundle']['path']} | {p['output_dir']}"})

md=['# Component-bound active-profile replay — Pilot-10','',f'Run: `{RUN_ID}`. Existing EvidenceBundles reused; no Trivy scan or collection run. Active profiles: VIPER, Self-Patch, FOB; Universal is separate. Ponta and Death were removed from active profiles before this replay.','',f'Pre-replay component binding: **{summary["case_count"]-1}/10 verified**. ENV-27 lacks a verified `finding.affects` relation connecting `CVE-2024-28085` to `bsdutils`; all four generators were blocked for that case.','', '| Case | Bound component / CVE | Binding | VIPER | Self-Patch | FOB | Universal |','|---|---|---|---|---|---|---|']
for c in summary['cases']:
    p={x['profile_id']:x for x in c['profiles']}
    def cell(x): return f"`{x['decision_status']}` / {x['readiness']} / {'prompt' if x['prompt_ready'] else 'no prompt'}"
    md.append(f"| {c['case_id']} | `{c['case_input']['component']}` / `{c['case_input']['cve']}` | {c['component_binding_status']} | {cell(p['viper'])} | {cell(p['self_patch'])} | {cell(p['fixing_outside_the_box'])} | {cell(p['universal'])} |")
md += ['',f"Prompts ready: **{sum(p['prompt_ready'] for c in summary['cases'] for p in c['profiles'])}/40**. OpenCode calls: **0**. Patch attempts: **0**. After-scans: **0**.",'','All output and source snapshots are under this run directory. The initial failed runner run `component-bound-replay-20261223T204121Z` is preserved and marked invalidated; this run uses the corrected bundle path.']
(RUN/'report.md').write_text('\n'.join(md)+'\n')
# Check the overwritten ledgers point at a complete 10 x 4 result set.
exp_check=json.loads(exp_path.read_text()); matrix_check=json.loads(matrix_path.read_text())
assert len(exp_check['cases'])==10
assert len(matrix_check['positions'])==40
assert len(list(csv.DictReader(csv_path.open(encoding='utf-8'))))==40
assert all(len(c['latest_run']['profiles'])==4 for c in exp_check['cases'])
print(json.dumps({'experiment_cases':len(exp_check['cases']),'matrix_positions':len(matrix_check['positions']),'csv_rows':40,'prompts':sum(p['prompt_ready'] for c in summary['cases'] for p in c['profiles']),'historical_matrix_positions':len(history)},indent=2))
