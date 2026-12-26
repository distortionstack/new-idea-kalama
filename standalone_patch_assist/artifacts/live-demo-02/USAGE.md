# LIVE-DEMO-02: operational steps

Run from the `new-idea-kalama` directory. Docker daemon access, the local lab images, running `kalama-workbench-modern` with Trivy and cached databases, and the project's `.venv` are required. The commands below reproduce this run's inputs; use a new container name and output directory for a new run.

1. **Select a local lab image.** Input: local Docker images. Output: `selection.json`; this run selected `vulhub/solr:8.11.0`. Preparation: create the output directory and exclude the previous demo's image.

   ```bash
   mkdir -p standalone_patch_assist/artifacts/live-demo-02
   docker image ls --format '{{.Repository}}:{{.Tag}}' | python3 -c 'import sys,secrets,json,pathlib; pool=sorted(x.strip() for x in sys.stdin if (x.startswith("vulhub/") or x.startswith("cve-")) and not x.startswith("cve-2021-40438-apache:")); result={"pool":pool,"method":"secrets.choice","selected":secrets.choice(pool)}; pathlib.Path("standalone_patch_assist/artifacts/live-demo-02/selection.json").write_text(json.dumps(result,indent=2)+"\n"); print(json.dumps(result,indent=2))'
   ```

2. **Start an isolated victim and scan its image.** Inputs: selected image, running workbench, cached Trivy database. Outputs: victim container and `trivy_report.json`. Preparation: substitute the selected image in both commands; no ports are published.

   ```bash
   docker run -d --network none --name patch-assist-live-demo-02 vulhub/solr:8.11.0
   docker exec kalama-workbench-modern trivy image --skip-db-update --skip-java-db-update --offline-scan --disable-telemetry --skip-version-check --scanners vuln --format json vulhub/solr:8.11.0 > standalone_patch_assist/artifacts/live-demo-02/trivy_report.json
   ```

3. **Acquire package evidence.** Input: victim's dpkg database. Output: `rootfs/var/lib/dpkg/status`. Preparation: ensure the victim uses dpkg; other package ecosystems require their own evidence preparation.

   ```bash
   mkdir -p standalone_patch_assist/artifacts/live-demo-02/rootfs/var/lib/dpkg
   docker cp patch-assist-live-demo-02:/var/lib/dpkg/status standalone_patch_assist/artifacts/live-demo-02/rootfs/var/lib/dpkg/status
   ```

4. **Select an applicable finding and prepare collection inputs.** Inputs: fresh Trivy report and acquired package database. Outputs: `selected_finding.json`, `image_identity.json`, `collection_policy.json`, `controls.json`. Preparation: inspect the report and select a matching CVE and package; this run selected `CVE-2016-7543` and `bash`. Adjust the selection and controls to fit the evidence.

   ```bash
   ./.venv/bin/python -c 'import json,pathlib; p=pathlib.Path("standalone_patch_assist/artifacts/live-demo-02").resolve(); d=json.loads((p/"trivy_report.json").read_text()); m=d["Metadata"]; f=next(v for r in d["Results"] for v in r.get("Vulnerabilities",[]) if v["VulnerabilityID"]=="CVE-2016-7543" and v["PkgName"]=="bash"); data={"selected_finding.json":f,"image_identity.json":{"identity_kind":"image","reference":d["ArtifactName"],"image_id":m["ImageID"],"trivy_artifact_id":d["ArtifactID"],"architecture":m["ImageConfig"]["architecture"],"os":m["OS"]},"collection_policy.json":{"automatic_acquisition":True,"read_only":True,"acquisition":{"enabled":True,"package_rootfs":str(p/"rootfs")}},"controls.json":{"fix_strategy":"PACKAGE_CHANGE","component_origin":"OS_PACKAGE","fix_source":"PACKAGE_REPOSITORY","fix_selection_policy":"MINIMUM_FIXED"}}; [(p.joinpath(k).write_text(json.dumps(v,indent=2)+"\n")) for k,v in data.items()]; print(f["VulnerabilityID"],f["PkgName"],f["InstalledVersion"],f["FixedVersion"])'
   ```

5. **Collect and validate the bundle.** Inputs: prepared identity, fresh scan, selected CVE and policy. Outputs: `collection/evidence_bundle.json` and `bundle_validation.json`. Preparation: check that the validation report says `valid: true` and inspect any collection warnings.

   ```bash
   ./.venv/bin/python -m standalone_patch_assist.cli collect --image standalone_patch_assist/artifacts/live-demo-02/image_identity.json --trivy-report standalone_patch_assist/artifacts/live-demo-02/trivy_report.json --finding CVE-2016-7543 --policy standalone_patch_assist/artifacts/live-demo-02/collection_policy.json --output-dir standalone_patch_assist/artifacts/live-demo-02/collection
   ./.venv/bin/python -m standalone_patch_assist.cli validate --bundle standalone_patch_assist/artifacts/live-demo-02/collection/evidence_bundle.json --output standalone_patch_assist/artifacts/live-demo-02/bundle_validation.json
   ```

6. **Generate the v4 prompt.** Inputs: validated bundle and controls. Outputs: `generation/final_prompt.txt`, readiness and supporting generation artifacts. Preparation: inspect readiness and the resulting prompt before use.

   ```bash
   ./.venv/bin/python -m standalone_patch_assist.cli generate --bundle standalone_patch_assist/artifacts/live-demo-02/collection/evidence_bundle.json --strategy PACKAGE_CHANGE --controls standalone_patch_assist/artifacts/live-demo-02/controls.json --output-dir standalone_patch_assist/artifacts/live-demo-02/generation
   ```

7. **Stop the isolated victim.** Input: victim container name. Output: stopped container. Preparation: complete evidence collection first.

   ```bash
   docker stop patch-assist-live-demo-02
   ```
