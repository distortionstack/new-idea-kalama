# Fresh Replay — CVE-2021-2163

Input was re-collected from `research/viper_ra_runs/default-20261217T190554Z/inputs/trivy_report.json` and `image_identity.json`; no Historical Bundle was read. The Debian Snapshot was fetched once from the allowlisted URL in `collection_policy.json` with an 8 MiB package-metadata limit and its downloaded content digest was recorded.

## Collection

- Bundle: `collection/evidence_bundle.json`
- Contract: `2.0.0`
- Status: `PARTIAL` (the package-context provider has no repository field; this does not invalidate the candidate metadata result)
- Observations: `29`
- Candidate availability provider: `COLLECTED`
- Candidate: `openjdk-8-jre-headless@8u292-b10-0+deb9u1`
- Availability observations: `package.available_version=8u292-b10-0+deb9u1`, `repository.version_available=true`, `repository.package_available=true`

## Verified relations

| Predicate | Relation ID | Evidence reference | Authority method |
|---|---|---|---|
| `finding.affects` | `37ea903b-c8a5-4907-b832-dfef5a1e22ef` | `2874fb28-4d86-41a8-a79b-ccc37bd347c2` | `trivy-json-pointer-v1` |
| `candidate.compatible` | `150789d7-cd3f-4ff1-946f-b71a76447462` | `afc2c044-3341-4283-aad6-3f63743e551d` | `debian-package-metadata-v1` |
| `candidate.corrects` | `ca39e11a-0a0a-47ea-9dbc-efdfca1b85b4` | `54554e8e-6220-4d9b-b873-ddb2fc1591e2` | `debian-security-tracker-v1` |

## Profile replay

| Profile | Decision | Result |
|---|---|---|
| VIPER | `CONTROL_CONFLICT` | caller strategy is not supported by current applicability evidence |
| Self-Patch | `CONTROL_CONFLICT` | profile rule does not recognize caller-selected Self-Patch strategy |
| FOB | `INSUFFICIENT_EVIDENCE` | required `PACKAGE_CHANGE` evidence is missing/not applicable under its rule |
| Ponta | `INSUFFICIENT_EVIDENCE` | correction/compatibility are not established for its dependency-context rule |
| Death Is Not the End | `CONTROL_CONFLICT` | profile rule does not recognize caller-selected Death mode |

Final prompts: `0` (no profile was both `SELECTED` and prompt-ready).

## Verification

`518 passed, 4 skipped, 161 subtests passed` across `standalone_patch_assist/tests` and `standalone_evidence_collector/tests`.

Implementation points: Debian context gate and metadata hand-off are in `standalone_evidence_collector/service/acquisition_runtime.py:183-207,703-734`; CLI host pinning is in `standalone_patch_assist/cli.py:138-160`; post-collector relation production is in `standalone_patch_assist/pipeline.py:354-449`.

Remaining blockers are profile-rule applicability/control interpretation, not missing Debian availability or Authority relations in this Fresh Replay.
