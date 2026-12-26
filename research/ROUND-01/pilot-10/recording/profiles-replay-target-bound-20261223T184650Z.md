> **INVALIDATED:** This replay omitted `build_host_authority(bundle)`; candidate evidence checks did not run as in the CLI. Use [the corrected authority-backed replay](profiles-replay-authority-corrected-20261223T185250Z.md).

# Target-bound replay — other research profiles

Run: `profiles-replay-target-bound-20261223T184650Z`. Reuses EvidenceBundles from `viper-replay-target-bound-20261223T184307Z`; no scans, OpenCode calls, or patch attempts.

Each profile replay uses that case/profile’s controls from its existing `replay4-*` artifacts. The replay outputs are new and isolated by case and profile.

| Case | Self-Patch | FOB | Ponta | Death | Zero-Shot |
|---|---|---|---|---|---|
| ENV-01 | INSUFFICIENT_EVIDENCE / — / no prompt | INSUFFICIENT_EVIDENCE / FOB-31 / no prompt | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / no prompt | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / no prompt | ERROR / — / no prompt |
| ENV-03 | INSUFFICIENT_EVIDENCE / — / no prompt | INSUFFICIENT_EVIDENCE / FOB-31 / no prompt | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / no prompt | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / no prompt | ERROR / — / no prompt |
| ENV-04 | INSUFFICIENT_EVIDENCE / — / no prompt | INSUFFICIENT_EVIDENCE / FOB-31 / no prompt | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / no prompt | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / no prompt | ERROR / — / no prompt |
| ENV-07 | INSUFFICIENT_EVIDENCE / — / no prompt | INSUFFICIENT_EVIDENCE / FOB-31 / no prompt | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / no prompt | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / no prompt | ERROR / — / no prompt |
| ENV-08 | INSUFFICIENT_EVIDENCE / — / no prompt | INSUFFICIENT_EVIDENCE / FOB-31 / no prompt | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / no prompt | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / no prompt | ERROR / — / no prompt |
| ENV-11 | INSUFFICIENT_EVIDENCE / — / no prompt | INSUFFICIENT_EVIDENCE / FOB-31 / no prompt | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / no prompt | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / no prompt | ERROR / — / no prompt |
| ENV-13 | INSUFFICIENT_EVIDENCE / — / no prompt | INSUFFICIENT_EVIDENCE / FOB-31 / no prompt | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / no prompt | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / no prompt | ERROR / — / no prompt |
| ENV-18 | INSUFFICIENT_EVIDENCE / — / no prompt | INSUFFICIENT_EVIDENCE / FOB-31 / no prompt | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / no prompt | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / no prompt | ERROR / — / no prompt |
| ENV-23 | INSUFFICIENT_EVIDENCE / — / no prompt | INSUFFICIENT_EVIDENCE / FOB-31 / no prompt | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / no prompt | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / no prompt | ERROR / — / no prompt |
| ENV-27 | INSUFFICIENT_EVIDENCE / — / no prompt | INSUFFICIENT_EVIDENCE / FOB-31 / no prompt | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / no prompt | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / no prompt | ERROR / — / no prompt |

## Result

- `self_patch`: 0/10 READY. All cases stop because `applicability evidence for TARGETED_OS_PACKAGE` is missing.
- `fixing_outside_the_box`: 0/10 READY. All cases stop because required evidence for `FOB-31` is missing.
- `ponta`: 0/10 READY. All cases stop because verified candidate correction and compatibility are missing.
- `death_is_not_the_end`: 0/10 READY. All cases stop because required evidence for `IMPLICIT_UPDATE` is missing.
- `zero_shot_vulnerability_repair`: 0/10 READY. All cases error before readiness evaluation because each validated EvidenceBundle exceeds the profile’s 65,536-byte limit (`research_profiles/zero_shot_vulnerability_repair/generation.json`).

The four decision profiles returned `INSUFFICIENT_EVIDENCE`; none generated a prompt. Zero-Shot failed its configured input-size check, so it did not produce a decision or prompt. No evidence or control was added to force a route.

## Artifacts

Per-case/per-profile sidecars, controls, prompt outputs (none READY), and error files: `research/ROUND-01/pilot-10/ENV-xx/profiles-replay-target-bound-20261223T184650Z/profiles/<profile>/`.
Machine-readable results: `research/ROUND-01/pilot-10/recording/profiles-replay-target-bound-20261223T184650Z.json`.
Source EvidenceBundles and target/component binding remain in the Viper target-bound run listed above.
