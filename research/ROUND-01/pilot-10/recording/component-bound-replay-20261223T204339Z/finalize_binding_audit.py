import csv, json
from pathlib import Path
ROOT=Path.cwd(); PILOT=ROOT/'research/ROUND-01/pilot-10'; RUN_ID='component-bound-replay-20261223T204339Z'; RUN=PILOT/'recording'/RUN_ID
summary=json.loads((RUN/'run_summary.json').read_text()); audit=json.loads((RUN/'binding_audit.json').read_text())
cases_in={x['case_id']:x for x in json.loads((PILOT/'case_inputs.json').read_text())}
for a in audit['cases']:
    c=bundle=None
    p=PILOT/a['bundle_path']; bundle=json.loads(p.read_text()); cid=a['case_id']; target=cases_in[cid].get('pilot10_target',{})
    subjects={s.get('subject_id'):json.loads(s.get('identity_key',{}).get('canonical_form','{}')) for s in bundle.get('identities',{}).get('subjects',[])}
    cids={sid for sid,x in subjects.items() if x.get('name')==target.get('component_name')}
    installed=[]
    for o in bundle.get('observations',[]):
        if o.get('predicate')=='package.installed_version' and o.get('subject_ref') in cids:
            v=o.get('value',{}); installed.append(v.get('value') if isinstance(v,dict) else v)
    match=next((x for x in a['observed']['matching_finding_affects_relations'] if x.get('verification',{}).get('status')=='VERIFIED'),None)
    binding={'component_subject_ids':sorted(cids),'installed_versions_bound_to_component':sorted(set(map(str,installed))),'expected_installed_version':target.get('installed_version'),'installed_version_matches':str(target.get('installed_version')) in set(map(str,installed)),'relation_id':match.get('relation_id') if match else None,'relation_evidence_reference_ids':match.get('evidence_reference_ids',[]) if match else [],'relation_verification':match.get('verification') if match else None}
    a['observed']['bound_component_details']=binding
    c=next(x for x in summary['cases'] if x['case_id']==cid); c['component_binding']=binding
    for prof in c['profiles']:
        if prof['profile_id']=='universal': cited='NOT_APPLICABLE_UNIVERSAL'
        elif not match: cited=False
        else:
            dpath=ROOT/prof['output_dir']/'decision_result.json'
            decision=json.loads(dpath.read_text()) if dpath.is_file() else {}
            cited=bool(set(binding['relation_evidence_reference_ids']) & set(decision.get('evidence_references',[])))
        prof['binding_evidence_reference_cited_by_decision']=cited
    case_path=PILOT/cid/RUN_ID/'case_result.json'
    case_path.write_text(json.dumps(c,ensure_ascii=False,indent=2)+'\n')
    audit_case_path=RUN/'validation'/cid/'binding_audit.json'
    audit_case_path.parent.mkdir(parents=True,exist_ok=True)
    audit_case_path.write_text(json.dumps(a,ensure_ascii=False,indent=2)+'\n')
audit['verified_cases']=sum(x['binding_status']=='VERIFIED' for x in audit['cases'])
audit['blocked_cases']=len(audit['cases'])-audit['verified_cases']
(RUN/'binding_audit.json').write_text(json.dumps(audit,ensure_ascii=False,indent=2)+'\n')
(RUN/'run_summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n')

exp_path=PILOT/'recording/experiment.json'; exp=json.loads(exp_path.read_text())
for c in summary['cases']:
    entry=next(x for x in exp['cases'] if x['case_id']==c['case_id'])
    entry['latest_run']['profiles']=c['profiles']
    entry['profiles']=c['profiles']
    entry['latest_run']['component_binding']=c['component_binding']
exp_path.write_text(json.dumps(exp,ensure_ascii=False,indent=2)+'\n')

matrix_path=PILOT/'matrix.json'; matrix=json.loads(matrix_path.read_text())
for pos in matrix['positions']:
    c=next(x for x in summary['cases'] if x['case_id']==pos['case_id'])
    p=next(x for x in c['profiles'] if x['profile_id']==pos['profile_id'])
    pos['binding_evidence_reference_cited_by_decision']=p['binding_evidence_reference_cited_by_decision']
    pos['bound_installed_version']=c['component_binding']['installed_versions_bound_to_component']
matrix_path.write_text(json.dumps(matrix,ensure_ascii=False,indent=2)+'\n')

csv_path=PILOT/'recording/matrix.csv'; rows=list(csv.DictReader(csv_path.open(encoding='utf-8')))
headers=list(rows[0])+['Binding ref cited by decision']
for row in rows:
    c=next(x for x in summary['cases'] if x['case_id']==row['Case'])
    p=next(x for x in c['profiles'] if x['profile_id']==row['Profile ID'])
    row['Binding ref cited by decision']=str(p['binding_evidence_reference_cited_by_decision']).lower() if isinstance(p['binding_evidence_reference_cited_by_decision'],bool) else p['binding_evidence_reference_cited_by_decision']
with csv_path.open('w',newline='',encoding='utf-8') as f:
    writer=csv.DictWriter(f,fieldnames=headers); writer.writeheader(); writer.writerows(rows)

report=RUN/'report.md'; text=report.read_text()
text=text.replace('Pre-replay component binding: **9/10 verified**. ENV-27 lacks a verified `finding.affects` relation connecting `CVE-2024-28085` to `bsdutils`; all four generators were blocked for that case.', 'Pre-replay component binding: **9/10 verified**. All 10 bundles contain the selected component and installed version bound to the component identity; ENV-27 lacks a verified `finding.affects` relation connecting `CVE-2024-28085` to `bsdutils`, so all four generators were blocked for that case. In the deterministic profile decisions, the verified binding reference is cited for every verified case except VIPER ENV-03 and ENV-08; those two still have the verified relation in the bundle but the decision output omitted its evidence reference.')
report.write_text(text)
print(json.dumps({'verified_component_relations':audit['verified_cases'],'missing_relation_cases':[x['case_id'] for x in audit['cases'] if x['binding_status']!='VERIFIED'],'installed_version_matches':sum(x['observed']['bound_component_details']['installed_version_matches'] for x in audit['cases']),'binding_ref_not_cited':[(c['case_id'],p['profile_id']) for c in summary['cases'] for p in c['profiles'] if p['binding_evidence_reference_cited_by_decision'] is False]},indent=2))
