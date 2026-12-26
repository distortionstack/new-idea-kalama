# Final profile pipeline verification

Input: `artifacts/fresh_replay_cve_2021_2163/collection/evidence_bundle.json`

The original bundle was not modified. Outputs were written under this directory.

## Changes

- `standalone_patch_assist/pipeline.py:161-196` builds the existing host-authority verifier from the bundle's pinned Trivy, Debian Snapshot, and Debian Security Tracker sources. It re-verifies content and relations; bundle trust/status alone is not accepted.
- `standalone_patch_assist/cli.py:225-232` passes that authority into `compose_profiled_bundle()`.
- `standalone_patch_assist/profile_pipeline.py:110-146` keeps research controls/strategy separate from execution controls/strategy and passes the selected execution mechanism to Composer. Both sets are retained in `decision_manifest.json`.

## Host Authority

With network access to the existing allowlisted sources, the resolver accepted:

- `finding.affects`: 1 (`relation_id=37ea903b-c8a5-4907-b832-dfef5a1e22ef`, evidence `2874fb28-4d86-41a8-a79b-ccc37bd347c2`)
- `candidate.corrects`: 1 (`relation_id=ca39e11a-0a0a-47ea-9dbc-efdfca1b85b4`, evidence `54554e8e-6220-4d9b-b873-ddb2fc1591e2`)
- `candidate.compatible`: 1 (`relation_id=150789d7-cd3f-4ff1-946f-b71a76447462`, evidence `afc2c044-3341-4283-aad6-3f63743e551d`)

## Normal CLI replay

Each command was:

```text
./.venv/bin/python -m standalone_patch_assist.cli profile-generate --bundle artifacts/fresh_replay_cve_2021_2163/collection/evidence_bundle.json --profile <profile> --controls <json> --output-dir artifacts/fresh_replay_cve_2021_2163_final_verified/<profile>/out
```

All five processes exited `0`:

| Profile | Decision | Execution strategy | Readiness | Prompt |
|---|---|---|---|---|
| viper | `CONTROL_CONFLICT` | — | — | no |
| self_patch | `SELECTED` | `PACKAGE_CHANGE` | `PATCH_GENERATION` / `READY` | yes |
| fixing_outside_the_box | `SELECTED` | `PACKAGE_CHANGE` | `PATCH_GENERATION` / `READY` | yes |
| ponta | `UNSUPPORTED_MECHANISM` | — | — | no |
| death_is_not_the_end | `INSUFFICIENT_EVIDENCE` | — | — | no |

Final prompt count: **2**.

| Profile | Research strategy | Execution strategy | `final_prompt.txt` SHA-256 |
|---|---|---|---|
| self_patch | `TARGETED_OS_PACKAGE` | `PACKAGE_CHANGE` | `e3cc6dfa1d1c3bd3f47bd868e4848d7df1dba09bde4b48325e67cb8e8920297c` |
| fixing_outside_the_box | `FOB-31` | `PACKAGE_CHANGE` | `dcfc32b50bfd6e67e3787d3f18e8b747ce09e8846b3c935b736ab15bf2b65dfe` |

The prompts are different. The common execution mechanism is expected; profile-specific research rule, reason, profile identity, and evidence binding remain in the trusted `SYSTEM RESEARCH DECISION` block. No artificial prompt differences were introduced.

## Tests

- Targeted: `37 passed, 10 subtests passed`.
- Full: `518 passed, 4 skipped, 161 subtests passed`.

## Remaining blockers

These are original rule/evidence limitations, not integration defects: VIPER's valid `dpkg` route remains `CONTROL_CONFLICT`; Ponta lacks the source/dependency evidence required for its mechanism; Death Is Not the End lacks verified image lineage. No Decision Rule or Composer validation rule was changed.
