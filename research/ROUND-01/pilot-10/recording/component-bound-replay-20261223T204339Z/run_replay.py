import hashlib, json, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path
sys.path.insert(0, str(Path.cwd()))
from standalone_patch_assist.profile_pipeline import PROFILE_NAMES
ROOT=Path.cwd()
PILOT=ROOT/'research/ROUND-01/pilot-10'
RUN_ID='component-bound-replay-20261223T204339Z'
RUN=PILOT/'recording'/RUN_ID
cases=json.loads((PILOT/'case_inputs.json').read_text())
run_started=utc() if 'utc' in globals() else datetime.now(timezone.utc).isoformat().replace('+00:00','Z')
audit=json.loads((RUN/'binding_audit.json').read_text())
audits={x['case_id']:x for x in audit['cases']}
profiles=[*PROFILE_NAMES, 'universal']
def utc(): return datetime.now(timezone.utc).isoformat().replace('+00:00','Z')
def rel(path): return str(path.relative_to(ROOT))
results=[]
for case in cases:
    cid=case['case_id']; binding=audits[cid]
    bundle=PILOT/binding['bundle_path']
    case_run=PILOT/cid/RUN_ID
    profiles_dir=case_run/'profiles'; profiles_dir.mkdir(parents=True,exist_ok=True)
    profile_results=[]
    for profile in profiles:
        out=profiles_dir/profile
        record={'profile_id':profile,'component_binding_status':binding['binding_status'],'opencode_status':'NOT_INVOKED','patch_status':'NOT_RUN','after_scan_status':'NOT_RUN'}
        if binding['binding_status']!='VERIFIED':
            out.mkdir(parents=True,exist_ok=True)
            skipped={'status':'BLOCKED_COMPONENT_BINDING','reason':'No verified finding.affects relation binds the case CVE to its selected component in this case EvidenceBundle.','expected':binding['expected'],'evidence_refs':[]}
            (out/'replay_skipped.json').write_text(json.dumps(skipped,ensure_ascii=False,indent=2)+'\n')
            record.update({'decision_status':'BLOCKED_COMPONENT_BINDING','strategy':None,'reason':skipped['reason'],'missing_evidence':['verified finding.affects relation for the selected case CVE and component'],'readiness':'NOT_RUN','prompt_ready':False,'prompt_path':None,'exit_code':None,'output_dir':rel(out),'artifact_paths':{'replay_skipped':rel(out/'replay_skipped.json')}})
            profile_results.append(record); continue
        out.parent.mkdir(parents=True,exist_ok=True)
        if profile=='universal':
            cmd=[sys.executable,'-m','standalone_patch_assist.cli','generate','--strategy','UNIVERSAL_STRATEGY','--bundle',str(bundle),'--output-dir',str(out)]
        else:
            cmd=[sys.executable,'-m','standalone_patch_assist.cli','profile-generate','--bundle',str(bundle),'--profile',profile,'--output-dir',str(out)]
        start=utc(); proc=subprocess.run(cmd,cwd=ROOT,capture_output=True,text=True); end=utc()
        out.mkdir(parents=True,exist_ok=True)
        (out/'command.json').write_text(json.dumps({'argv':cmd,'cwd':str(ROOT),'started_at_utc':start,'finished_at_utc':end},ensure_ascii=False,indent=2)+'\n')
        (out/'stdout.log').write_text(proc.stdout); (out/'stderr.log').write_text(proc.stderr); (out/'exit_code.txt').write_text(f'{proc.returncode}\n')
        decision_path=out/'decision_result.json'; readiness_path=out/'readiness.json'; prompt_path=out/'final_prompt.txt'
        decision=json.loads(decision_path.read_text()) if decision_path.is_file() else None
        readiness=json.loads(readiness_path.read_text()) if readiness_path.is_file() else None
        ready=bool(readiness and (readiness.get('ready') is True or readiness.get('status')=='READY'))
        if profile=='universal':
            status='UNIVERSAL' if proc.returncode==0 else 'CLI_ERROR'
            strategy='UNIVERSAL_STRATEGY'
            reason=(readiness.get('status') or ('READY' if ready else 'INFORMATION_REQUIRED')) if readiness else proc.stderr.strip()
            missing=(readiness.get('missing',[]) if readiness else [])
        else:
            status=decision.get('status','CLI_ERROR') if decision else 'CLI_ERROR'
            strategy=decision.get('research_strategy_id') if decision else None
            reason=decision.get('reason','') if decision else proc.stderr.strip()
            missing=decision.get('missing_requirements',[]) if decision else []
        artifacts={}
        for label,path in (('decision_result',decision_path),('readiness',readiness_path),('final_prompt',prompt_path),('stdout',out/'stdout.log'),('stderr',out/'stderr.log'),('command',out/'command.json')):
            if path.is_file(): artifacts[label]={'path':rel(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}
        record.update({'decision_status':status,'strategy':strategy,'reason':reason,'missing_evidence':missing,'readiness':readiness.get('status','READY' if ready else 'INFORMATION_REQUIRED') if readiness else 'NOT_AVAILABLE','prompt_ready':bool(prompt_path.is_file() and ready),'prompt_path':rel(prompt_path) if prompt_path.is_file() else None,'exit_code':proc.returncode,'output_dir':rel(out),'artifact_paths':artifacts})
        profile_results.append(record)
    llm_path=PILOT/'recording'/cid/RUN_ID/'llm_response.json'
    llm_path.parent.mkdir(parents=True,exist_ok=True)
    llm={'run_id':RUN_ID,'case_id':cid,'status':'NOT_INVOKED','reason':'This replay records profile decisions and prompt readiness only; OpenCode was not requested or invoked.','profiles':[{'profile_id':p['profile_id'],'prompt_ready':p['prompt_ready'],'opencode_status':'NOT_INVOKED'} for p in profile_results]}
    llm_path.write_text(json.dumps(llm,ensure_ascii=False,indent=2)+'\n')
    case_result={'run_id':RUN_ID,'case_id':cid,'case_input':{'image_reference':case.get('image_reference_or_fixture_identity'),'cve':binding['expected']['cve'],'component':binding['expected']['component'],'installed_version':binding['expected']['installed_version']},'bundle':{'path':binding['bundle_path'],'bundle_id':binding['bundle_id'],'sha256':binding['bundle_sha256'],'validation_exit_code':binding['bundle_validation_exit_code']},'component_binding_status':binding['binding_status'],'profiles':profile_results,'opencode_invoked':False,'patch_attempts':0,'patch_successes':0,'after_scans':0,'llm_response_artifact':rel(llm_path)}
    (case_run/'case_result.json').write_text(json.dumps(case_result,ensure_ascii=False,indent=2)+'\n')
    results.append(case_result)
summary={'run_id':RUN_ID,'run_kind':'COMPONENT_BOUND_ACTIVE_PROFILE_AND_UNIVERSAL_REPLAY','started_at_utc':run_started,'finished_at_utc':utc(),'scans_run':0,'collector_runs':0,'opencode_invoked':False,'patch_attempts':0,'patch_successes':0,'after_scans':0,'profiles':profiles,'case_count':len(results),'profile_result_count':sum(len(x['profiles']) for x in results),'cases':results}
(RUN/'run_summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({'run_id':RUN_ID,'cases':len(results),'profile_results':summary['profile_result_count'],'prompt_ready':sum(p['prompt_ready'] for c in results for p in c['profiles']),'blocked_component_binding':sum(c['component_binding_status']!='VERIFIED' for c in results),'statuses':{profile:{status:sum(p['profile_id']==profile and p['decision_status']==status for c in results for p in c['profiles']) for status in sorted({p['decision_status'] for c in results for p in c['profiles'] if p['profile_id']==profile})} for profile in profiles}},indent=2))
