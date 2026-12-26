import datetime, json, secrets, subprocess
from pathlib import Path

out = Path(__file__).resolve().parent
log = []
def run(args, output=None):
    result = subprocess.run(args, capture_output=True, text=True)
    log.append({'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'command': args, 'exit_code': result.returncode, 'stdout': result.stdout if output is None else f'see {output}', 'stderr': result.stderr})
    if output is not None:
        (out / output).write_text(result.stdout)
    (out / 'live_scan_log.json').write_text(json.dumps(log, indent=2) + '\n')
    if result.returncode:
        raise SystemExit(result.returncode)
    return result.stdout.strip()

pool = ['cve-2021-40438-apache:latest', 'cve-2021-42013-apache:latest', 'cve-2021-41773-apache:latest']
image = secrets.choice(pool)
(out / 'selection.json').write_text(json.dumps({'pool': pool, 'method': 'Python secrets.choice', 'selected': image}, indent=2) + '\n')
run(['docker', 'image', 'ls', '--no-trunc'], 'local_images.txt')
run(['docker', 'image', 'inspect', image], 'image_inspect.json')
run(['docker', 'run', '-d', '--network', 'none', '--name', 'patch-assist-live-demo-01', image])
run(['docker', 'inspect', 'patch-assist-live-demo-01'], 'container_inspect.json')
run(['docker', 'exec', 'kalama-workbench-modern', 'trivy', '--version'], 'trivy_version.txt')
run(['docker', 'exec', 'kalama-workbench-modern', 'trivy', 'image', '--skip-db-update', '--skip-java-db-update', '--offline-scan', '--disable-telemetry', '--skip-version-check', '--scanners', 'vuln', '--format', 'json', image], 'trivy_report.json')
