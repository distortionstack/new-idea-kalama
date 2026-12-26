import hashlib, json, subprocess, sys
from pathlib import Path
ROOT=Path.cwd()
PILOT=ROOT/'research/ROUND-01/pilot-10'
RUN_ID='component-bound-replay-20261223T204121Z'
RUN=PILOT/'recording'/RUN_ID
cases=json.loads((PILOT/'case_inputs.json').read_text())
def val(record):
    value=record.get('value', {})
    return value.get('value', value) if isinstance(value, dict) else value
def canon(subject):
    key=subject.get('identity_key', {})
    try: return json.loads(key.get('canonical_form', '{}'))
    except Exception: return {}
results=[]
for case in cases:
    cid=case['case_id']; target=case.get('pilot10_target',{})
    bundle_rel=f'{cid}/viper-replay-target-bound-20261223T184307Z/collection/evidence_bundle.json'
    bundle_path=PILOT/bundle_rel
    case_dir=RUN/'validation'/cid; case_dir.mkdir(parents=True, exist_ok=True)
    bundle=json.loads(bundle_path.read_text())
    sha=hashlib.sha256(bundle_path.read_bytes()).hexdigest()
    cmd=[sys.executable,'-m','standalone_patch_assist.cli','validate','--bundle',str(bundle_path)]
    proc=subprocess.run(cmd,cwd=ROOT,capture_output=True,text=True)
    (case_dir/'command.json').write_text(json.dumps({'argv':cmd,'cwd':str(ROOT)},indent=2)+'\n')
    (case_dir/'stdout.log').write_text(proc.stdout)
    (case_dir/'stderr.log').write_text(proc.stderr)
    (case_dir/'exit_code.txt').write_text(f'{proc.returncode}\n')
    try: validation=json.loads(proc.stdout)
    except Exception: validation={'status':'UNPARSED','stdout':proc.stdout}
    subjects={s.get('subject_id'):s for s in bundle.get('identities',{}).get('subjects',[])}
    attrs={sid:canon(s) for sid,s in subjects.items()}
    cve=target.get('vulnerability_id'); comp_name=target.get('component_name')
    finding_ids={sid for sid,a in attrs.items() if a.get('vulnerability_id')==cve}
    component_ids={sid for sid,a in attrs.items() if a.get('name')==comp_name}
    binds=[]
    for rel in bundle.get('fact_registry',{}).get('relations',[]):
        if rel.get('predicate')!='finding.affects': continue
        finding=rel.get('subject',{}).get('identity_id'); component=rel.get('object',{}).get('identity_id')
        if finding in finding_ids and component in component_ids:
            binds.append({'relation_id':rel.get('relation_id'),'verification':rel.get('verification',{}),'evidence_reference_ids':rel.get('evidence_reference_ids',[]),'finding_id':finding,'component_id':component})
    target_images={sid for sid,a in attrs.items() if a.get('kind')=='image' and a.get('image_id')==case.get('image_digest')}
    image_ref_values={str(val(o)) for o in bundle.get('observations',[]) if o.get('predicate')=='target.image.reference'}
    case_image=case.get('image_reference_or_fixture_identity')
    scope_cves=bundle.get('request',{}).get('scope',{}).get('vulnerability_selectors',[])
    exact_bundle_binding=bool(binds and any(x['verification'].get('status')=='VERIFIED' for x in binds) and cve in scope_cves and case_image in image_ref_values and target_images)
    item={'case_id':cid,'run_id':RUN_ID,'bundle_path':bundle_rel,'bundle_id':bundle.get('bundle_id'),'bundle_sha256':sha,'bundle_validation_exit_code':proc.returncode,'bundle_validation':validation,'expected':{'image_reference':case_image,'image_id':case.get('image_digest'),'cve':cve,'component':comp_name,'installed_version':target.get('installed_version')},'observed':{'image_references':sorted(image_ref_values),'image_identity_ids':sorted(target_images),'vulnerability_scope':scope_cves,'finding_subject_ids':sorted(finding_ids),'component_subject_ids':sorted(component_ids),'matching_finding_affects_relations':binds},'binding_status':'VERIFIED' if exact_bundle_binding else 'BLOCKED_COMPONENT_BINDING'}
    (case_dir/'binding_audit.json').write_text(json.dumps(item,ensure_ascii=False,indent=2)+'\n')
    results.append(item)
summary={'run_id':RUN_ID,'audit_kind':'PRE_REPLAY_CASE_COMPONENT_BINDING','scans_run':0,'collector_runs':0,'cases':results,'verified_cases':sum(x['binding_status']=='VERIFIED' for x in results),'blocked_cases':sum(x['binding_status']!='VERIFIED' for x in results)}
(RUN/'binding_audit.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({'verified_cases':summary['verified_cases'],'blocked_cases':summary['blocked_cases'],'cases':[{'case_id':x['case_id'],'binding_status':x['binding_status'],'bundle_validation_exit_code':x['bundle_validation_exit_code'],'binding_count':len(x['observed']['matching_finding_affects_relations'])} for x in results]},indent=2))
