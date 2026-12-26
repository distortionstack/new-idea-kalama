# Profile Decision Blocker Diagnosis

This is a read-only diagnosis of the Fresh Bundle at `artifacts/fresh_replay_cve_2021_2163/collection/evidence_bundle.json`. No source code or original replay artifact was changed.

## Root cause summary

The three relations are present in the Bundle, but the normal CLI path calls `compose_profiled_bundle` without an authority callback (`standalone_patch_assist/cli.py:224`). `compose_profiled_bundle` therefore calls the selector without authority (`standalone_patch_assist/profile_pipeline.py:79`). `EvidenceView` rejects every relation unless a relation authority callback returns true (`standalone_patch_assist/assembler/resolution.py:120-136`), so the normal Profile replay sees zero relations even though the Relation Producer verified them.

There is a second orchestration defect after a Profile is selected: `profile_pipeline.py:114-125` passes the Profile control map to the Composer, while `composer.py:769-770` requires `controls.fix_strategy` to equal the execution mechanism. `TARGETED_OS_PACKAGE` and `FOB-31` are research tactics, but the selected execution mechanism is `PACKAGE_CHANGE`; the CLI therefore fails instead of composing.

## Profile matrix

| Profile | Supported strategy/mode | Required evidence | Current blocker | Valid controls | Expected decision |
|---|---|---|---|---|---|
| VIPER | `PACKAGE_CHANGE`, `DEPENDENCY_CHANGE`, `ARTIFACT_REPLACEMENT`, `BASE_IMAGE_CHANGE` (`research_profiles/viper/decision.py:15-20`) | One scoped finding/component; OS package route also needs installed version and supported manager | Resolver drops `finding.affects`; even with relations, `_OS_MANAGERS` excludes `dpkg` (`viper/decision.py:21`), so the OS route is not applicable | `PACKAGE_CHANGE` is valid syntax (`viper/decision.py:249-254`) | `CONTROL_CONFLICT` under current evidence/rules; no selected route |
| Self-Patch | `WHOLE_UPGRADE`, `TARGETED_OS_PACKAGE`, `TARGETED_PIP_PACKAGE`, `TARGETED_SOURCE_BUILD` (`self_patch/decision.py:199-203`) | OS-owned component, fixed version, verified candidate availability and compatibility | Current `PACKAGE_CHANGE` is not a Self-Patch strategy; after authority is supplied the valid OS route selects | `TARGETED_OS_PACKAGE` | `SELECTED` → `PACKAGE_CHANGE` |
| FOB | Tactics such as `FOB-31`; `FOB-31` maps OS-owned install to `PACKAGE_CHANGE` (`fixing_outside_the_box/decision.py:235-240`) | OS ownership and fixed version for this tactic | Current `PACKAGE_CHANGE` is a mechanism, not a FOB tactic; CLI then hits the Composer control-namespace conflict | `FOB-31` | `SELECTED` → `PACKAGE_CHANGE` |
| Ponta | `UPDATE_SUITABILITY` | Verified affects/corrects/compatible plus dependency-control evidence | With authority, relations are accepted, but `source.path` plus `component.purl`/`dependency.graph` is required to mark candidate controlled (`ponta/decision.py:85-93`); Fresh Bundle has no `source.path` | `UPDATE_SUITABILITY` | `UNSUPPORTED_MECHANISM` under original rules |
| Death Is Not the End | `IMPLICIT_UPDATE`, `EXPLICIT_UPDATE`, `OVERWRITE` (`death_is_not_the_end/decision.py:160-170`) | Corrected candidate plus image lineage; explicit mode also needs Dockerfile/build context | Current `PACKAGE_CHANGE` is invalid; valid modes still lack verified image lineage | `IMPLICIT_UPDATE` (or `EXPLICIT_UPDATE`/`OVERWRITE` for separately evidenced cases) | `INSUFFICIENT_EVIDENCE` |

## Resolver proof

Without an authority callback, the existing resolver returns:

```text
finding.affects       0
candidate.corrects    0
candidate.compatible  0
```

With the existing host authorities (Trivy, Debian Snapshot, Debian Package Metadata, Debian Security Tracker) supplied read-only, it returns `1` for each predicate. This proves the relations are in the Bundle and can reach the Decision Engine; the normal CLI simply does not pass the authority.

## Diagnostic replay

Authority-aware replay command (exit `0`):

```text
PYTHONPATH=. ./.venv/bin/python artifacts/profile_diagnostic_replay.py
```

Artifacts: [summary.json](</home/distorion/kalama-labs-area/new-idea-kalama/artifacts/fresh_replay_cve_2021_2163_diagnostic/summary.json>)

Results with valid Profile controls:

- VIPER + `PACKAGE_CHANGE`: `CONTROL_CONFLICT` (`dpkg` is outside the original VIPER manager set).
- Self-Patch + `TARGETED_OS_PACKAGE`: `SELECTED`, execution mechanism `PACKAGE_CHANGE`, readiness `READY`, prompt generated.
- FOB + `FOB-31`: `SELECTED`, execution mechanism `PACKAGE_CHANGE`, readiness `READY`, prompt generated.
- Ponta + `UPDATE_SUITABILITY`: `UNSUPPORTED_MECHANISM`; missing dependency manifest/source control evidence.
- Death + `IMPLICIT_UPDATE`: `INSUFFICIENT_EVIDENCE`; missing lineage/remediation evidence.

The two isolated prompts are [Self-Patch](</home/distorion/kalama-labs-area/new-idea-kalama/artifacts/fresh_replay_cve_2021_2163_diagnostic/self_patch/final_prompt.txt>) and [FOB](</home/distorion/kalama-labs-area/new-idea-kalama/artifacts/fresh_replay_cve_2021_2163_diagnostic/fixing_outside_the_box/final_prompt.txt>). Their `readiness.json` files report `READY`; execution remains `HUMAN_APPROVAL_REQUIRED` as designed.

CLI replay with valid controls confirmed the orchestration problem: VIPER, Self-Patch, Ponta and Death exited `0` with non-selected decisions; FOB exited `2` with `explicit strategy conflicts with user fix_strategy control` (`composer.py:769-770`).

## Conclusion

The original Fresh replay produced zero prompts for two separate reasons: relations were not passed through the resolver authority boundary, and the CLI has no mapping from a selected Profile tactic to the Composer's execution control. Once those two orchestration issues are handled, existing Fresh evidence is already sufficient for Self-Patch and FOB; Ponta and Death still need their original profile-specific evidence, and VIPER remains limited by its original `dpkg` rule.

Smallest fixes, not implemented in this diagnosis:

1. Pass the same host Authority callback into `compose_profiled_bundle` from the CLI.
2. Keep Profile research controls separate from Composer execution controls; pass the selected execution mechanism as Composer `fix_strategy`.

No Research Definition, Taxonomy, Authority threshold, or Decision Rule was changed.
