import hashlib, json
from pathlib import Path

p = Path(__file__).resolve().parent
report = json.loads((p / 'trivy_report.json').read_text())
bundle = (p / 'collection/evidence_bundle.json').read_bytes()
generated_bundle = (p / 'generation/evidence_bundle.json').read_bytes()
validation = json.loads((p / 'bundle_validation.json').read_text())
readiness = json.loads((p / 'generation/readiness.json').read_text())
schema = json.loads((p / 'generation/response_schema.json').read_text())
prompt = (p / 'generation/final_prompt.txt').read_text()
container = json.loads((p / 'container_inspect.json').read_text())[0]
checks = {
    'container_running_isolated': container['State']['Running'] and container['HostConfig']['NetworkMode'] == 'none' and not container['NetworkSettings']['Ports'],
    'image_id_matches_scan': container['Image'] == report['Metadata']['ImageID'],
    'finding_in_fresh_scan': any(v.get('VulnerabilityID') == 'CVE-2020-8927' and v.get('PkgName') == 'libbrotli1' and v.get('FixedVersion') == '1.0.7-2+deb10u1' for r in report['Results'] for v in r.get('Vulnerabilities', [])),
    'bundle_valid': validation['valid'],
    'exact_bundle_bytes': bundle == generated_bundle,
    'generation_ready': readiness['mode'] == 'PATCH_GENERATION' and readiness['readiness']['generation_readiness']['status'] == 'READY',
    'target_evidence_and_controls': all(s in prompt for s in ['CVE-2020-8927', 'libbrotli1', '1.0.7-2+deb10u1', 'cve-2021-40438-apache:latest', 'PACKAGE_CHANGE', 'OS_PACKAGE', 'PACKAGE_REPOSITORY', 'MINIMUM_FIXED']),
    'response_v4_in_prompt': schema['$id'] == 'standalone.patch-response/v4' and json.dumps(schema, sort_keys=True, separators=(',', ':')) in prompt,
    'package_provider_did_not_fail': any(x['provider_name'] == 'package-context' and x['status'] in ('COLLECTED', 'PARTIAL') for x in json.loads(bundle)['provider_results']),
}
result = {'checks': checks, 'bundle_file_sha256': hashlib.sha256(bundle).hexdigest(), 'prompt_file_sha256': hashlib.sha256(prompt.encode()).hexdigest(), 'result': 'PASS' if all(checks.values()) else 'FAIL'}
(p / 'verification.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps(result, indent=2))
assert all(checks.values())
