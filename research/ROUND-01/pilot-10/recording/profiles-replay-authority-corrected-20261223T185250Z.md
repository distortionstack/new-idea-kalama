# Pilot-10 target-bound replay — corrected profile comparison

Run: `profiles-replay-authority-corrected-20261223T185250Z`. Uses the target-bound EvidenceBundles from `viper-replay-target-bound-20261223T184307Z`. No image scans, OpenCode calls, or patch attempts.

**Correction:** profile replay passes the same `build_host_authority(bundle)` verifier as `profile-generate`; the earlier 18:46 result omitted this argument and is marked invalidated. Universal ran through the CLI. The Viper column is from the preceding replay on this exact target-bound source run.

| Case | Viper | Self-Patch | FOB | Ponta | Death | Zero-Shot | Universal |
|---|---|---|---|---|---|---|---|
| ENV-01 | SELECTED / PACKAGE_CHANGE / READY | SELECTED / TARGETED_OS_PACKAGE / READY | INSUFFICIENT_EVIDENCE / FOB-31 / blocked | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / blocked | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / blocked | ERROR / — / blocked | COMPLETED / UNIVERSAL_STRATEGY / READY |
| ENV-03 | SELECTED / PACKAGE_CHANGE / READY | INSUFFICIENT_EVIDENCE / — / blocked | INSUFFICIENT_EVIDENCE / FOB-31 / blocked | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / blocked | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / blocked | ERROR / — / blocked | COMPLETED / UNIVERSAL_STRATEGY / READY |
| ENV-04 | SELECTED / PACKAGE_CHANGE / READY | SELECTED / TARGETED_OS_PACKAGE / READY | INSUFFICIENT_EVIDENCE / FOB-31 / blocked | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / blocked | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / blocked | ERROR / — / blocked | COMPLETED / UNIVERSAL_STRATEGY / READY |
| ENV-07 | SELECTED / PACKAGE_CHANGE / READY | SELECTED / TARGETED_OS_PACKAGE / READY | INSUFFICIENT_EVIDENCE / FOB-31 / blocked | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / blocked | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / blocked | ERROR / — / blocked | COMPLETED / UNIVERSAL_STRATEGY / READY |
| ENV-08 | SELECTED / PACKAGE_CHANGE / READY | INSUFFICIENT_EVIDENCE / — / blocked | INSUFFICIENT_EVIDENCE / FOB-31 / blocked | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / blocked | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / blocked | ERROR / — / blocked | COMPLETED / UNIVERSAL_STRATEGY / READY |
| ENV-11 | SELECTED / PACKAGE_CHANGE / READY | SELECTED / TARGETED_OS_PACKAGE / READY | INSUFFICIENT_EVIDENCE / FOB-31 / blocked | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / blocked | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / blocked | ERROR / — / blocked | COMPLETED / UNIVERSAL_STRATEGY / READY |
| ENV-13 | SELECTED / PACKAGE_CHANGE / READY | SELECTED / TARGETED_OS_PACKAGE / READY | INSUFFICIENT_EVIDENCE / FOB-31 / blocked | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / blocked | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / blocked | ERROR / — / blocked | COMPLETED / UNIVERSAL_STRATEGY / READY |
| ENV-18 | SELECTED / PACKAGE_CHANGE / READY | SELECTED / TARGETED_OS_PACKAGE / READY | INSUFFICIENT_EVIDENCE / FOB-31 / blocked | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / blocked | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / blocked | ERROR / — / blocked | COMPLETED / UNIVERSAL_STRATEGY / READY |
| ENV-23 | SELECTED / PACKAGE_CHANGE / READY | SELECTED / TARGETED_OS_PACKAGE / READY | INSUFFICIENT_EVIDENCE / FOB-31 / blocked | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / blocked | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / blocked | ERROR / — / blocked | COMPLETED / UNIVERSAL_STRATEGY / READY |
| ENV-27 | SELECTED / PACKAGE_CHANGE / READY | INSUFFICIENT_EVIDENCE / — / blocked | INSUFFICIENT_EVIDENCE / FOB-31 / blocked | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY / blocked | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE / blocked | ERROR / — / blocked | COMPLETED / UNIVERSAL_STRATEGY / READY |

## Totals

- Viper: 10/10 prompt READY.
- Universal: 10/10 prompt READY.
- Self-Patch: 7/10 prompt READY; ENV-03, ENV-08, and ENV-27 lack verified applicability for `TARGETED_OS_PACKAGE`.
- FOB: 0/10 READY; all lack required `FOB-31` evidence.
- Ponta: 0/10 READY; seven cases lack dependency manifest/source control evidence, and ENV-03/08/27 lack verified candidate correction and compatibility.
- Death: 0/10 READY; all lack required evidence for `IMPLICIT_UPDATE`.
- Zero-Shot: 0/10; direct profile generation stops because each EvidenceBundle exceeds its configured 65,536-byte limit.

For ENV-01 specifically, the earlier replay had **two Research Profiles READY (Viper and Self-Patch)** and **Universal READY** as well. The corrected replay reproduces that outcome: Self-Patch and Universal READY; Viper remains READY from the same target-bound Viper run.

The other profiles are still blocked for their own evidence gates; correcting the authority injection does not create missing FOB, Ponta, or Death evidence.

## Artifacts

Full machine-readable summary: `research/ROUND-01/pilot-10/recording/profiles-replay-authority-corrected-20261223T185250Z.json`.
Per-case/profile outputs and logs: `research/ROUND-01/pilot-10/ENV-xx/profiles-replay-authority-corrected-20261223T185250Z/profiles/<profile>/`.
The invalidated 18:46 artifacts are retained with an explicit invalidation note; do not use them as results.
