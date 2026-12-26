# Commands and manual steps

Run from `/home/distorion/kalama-labs-area/new-idea-kalama`. Docker commands required elevated access to the daemon. `live_scan.py` records timestamps, exact subprocess argument arrays, stdout/stderr, exit codes, local image list, image/container inspection, Trivy version and raw scan. It chooses randomly on each fresh run; the fixed container name must be unused before rerunning. Preserve existing artifacts separately before a new run.

1. `./.venv/bin/python standalone_patch_assist/artifacts/live-demo-01/live_scan.py` — exit 0. The script performs `docker image ls --no-trunc`, `docker image inspect IMAGE`, `docker run -d --network none --name patch-assist-live-demo-01 IMAGE`, `docker inspect patch-assist-live-demo-01`, `docker exec kalama-workbench-modern trivy --version`, and `docker exec kalama-workbench-modern trivy image --skip-db-update --skip-java-db-update --offline-scan --disable-telemetry --skip-version-check --scanners vuln --format json IMAGE`.
2. `docker inspect --format '{{.State.Status}} {{.HostConfig.NetworkMode}} {{json .NetworkSettings.Ports}}' patch-assist-live-demo-01` — exit 0, `running none {}`.
3. `mkdir -p standalone_patch_assist/artifacts/live-demo-01/rootfs/var/lib/dpkg` — exit 0.
4. `docker cp patch-assist-live-demo-01:/var/lib/dpkg/status standalone_patch_assist/artifacts/live-demo-01/rootfs/var/lib/dpkg/status` — exit 0, no output. This is a read-only evidence copy from the new container.
5. `./.venv/bin/python standalone_patch_assist/artifacts/live-demo-01/collect_generate.py` — exit 0 for collect, validate and generate. The script selects the stated finding from the fresh report, creates the image identity, policy and controls, and records exact commands and output in `workflow_log.json`. The first run's package provider failure is preserved in `first-attempt/`. If selecting a different image, choose an actual applicable finding from its fresh report and update the finding and verification scripts accordingly.
6. Apply `source_changes.patch`; the actual test command was `./.venv/bin/python -m unittest standalone_evidence_collector.tests.service.test_acquisition_planner` — exit 0, 13 tests passed. Rerun step 5 after the fix; final outputs are in `collection/` and `generation/`.
7. `./.venv/bin/python standalone_patch_assist/artifacts/live-demo-01/verify.py` — exit 0, all checks PASS; output saved to `verification.json`.
8. `docker stop patch-assist-live-demo-01` — exit 0, output `patch-assist-live-demo-01`.

The full container inspection was captured while running, before stopping. `rootfs/` is a partial, evidence-only copy containing the package database, not a reconstructed image. `prior-report.md` and `prior-execution-log.json` preserve the prior unsuccessful session.
