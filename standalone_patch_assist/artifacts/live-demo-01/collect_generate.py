import datetime, hashlib, json, subprocess, sys
from pathlib import Path

out = Path(__file__).resolve().parent
report = json.loads((out / 'trivy_report.json').read_text())
finding = next(v for r in report['Results'] for v in r.get('Vulnerabilities', []) if v['VulnerabilityID'] == 'CVE-2020-8927' and v['PkgName'] == 'libbrotli1')
(out / 'selected_finding.json').write_text(json.dumps(finding, indent=2) + '\n')
metadata = report['Metadata']
image = {'identity_kind': 'image', 'reference': report['ArtifactName'], 'image_id': metadata['ImageID'], 'trivy_artifact_id': report['ArtifactID'], 'architecture': metadata['ImageConfig']['architecture'], 'os': metadata['OS']}
(out / 'image_identity.json').write_text(json.dumps(image, indent=2) + '\n')
policy = {'automatic_acquisition': True, 'read_only': True, 'acquisition': {'enabled': True, 'package_rootfs': str(out / 'rootfs')}}
(out / 'collection_policy.json').write_text(json.dumps(policy, indent=2) + '\n')
controls = {'fix_strategy': 'PACKAGE_CHANGE', 'component_origin': 'OS_PACKAGE', 'fix_source': 'PACKAGE_REPOSITORY', 'fix_selection_policy': 'MINIMUM_FIXED'}
(out / 'controls.json').write_text(json.dumps(controls, indent=2) + '\n')
log = []
def run(args):
    p = subprocess.run(args, capture_output=True, text=True)
    log.append({'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'command': args, 'exit_code': p.returncode, 'stdout': p.stdout, 'stderr': p.stderr})
    (out / 'workflow_log.json').write_text(json.dumps(log, indent=2) + '\n')
    print(args[3], p.returncode, p.stdout, p.stderr, flush=True)
    if p.returncode:
        sys.exit(p.returncode)

cli = [sys.executable, '-m', 'standalone_patch_assist.cli']
run(cli + ['collect', '--image', str(out / 'image_identity.json'), '--trivy-report', str(out / 'trivy_report.json'), '--finding', 'CVE-2020-8927', '--policy', str(out / 'collection_policy.json'), '--output-dir', str(out / 'collection')])
bundle = out / 'collection' / 'evidence_bundle.json'
run(cli + ['validate', '--bundle', str(bundle), '--output', str(out / 'bundle_validation.json')])
run(cli + ['generate', '--bundle', str(bundle), '--strategy', 'PACKAGE_CHANGE', '--controls', str(out / 'controls.json'), '--output-dir', str(out / 'generation')])
(out / 'bundle_sha256.txt').write_text(hashlib.sha256(bundle.read_bytes()).hexdigest() + '\n')
