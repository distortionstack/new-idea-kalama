# Research Profiles without forced tactics — Pilot-10

Run: `profile-natural-route-20261223T191300Z`. Uses the same target-bound bundles and host authority as the corrected replay. No scans, OpenCode calls, or patch attempts. `fix_strategy` is unset for these profiles.

| Profile | Natural result | Meaning |
|---|---|---|
| FOB | `MULTIPLE_ALTERNATIVES` 10/10; 0 READY | Package evidence supports multiple FOB tactics (including FOB-01/FOB-03); no approved tie-break chooses one. FOB-31 is not selected because it means adding a distinct necessary component, not upgrading the existing affected package. |
| Ponta | `INSUFFICIENT_EVIDENCE` 10/10; 0 READY | Seven cases have verified correction/compatibility but no dependency-manifest/source-control evidence. ENV-03/08 lack verified correction/compatibility; ENV-27 also lacks finding-to-component binding. |
| Death | `INSUFFICIENT_EVIDENCE` 10/10; 0 READY | The evidence does not establish a patched same-tag base-image lineage or the original Dockerfile/build context needed for image-update tactics. |

The previous FOB/Ponta/Death replay reused controls that explicitly set `FOB-31`, `UPDATE_SUITABILITY`, and `IMPLICIT_UPDATE`. Its results describe those forced routes; they do not establish that those routes are suitable for every case. This unforced replay records the profiles' natural deterministic outcomes.
