# EXP-01 continuation — 2026-12-19

Status: **PREPARATION_ACCEPTED / INFERENCE_BLOCKED**. P00 and the accepted evaluation baseline are reused. The previous experiment directory and its manifest remain unchanged; this subdirectory is a new revision.

P01 and P02 retain their respective experimental definitions while giving only the modified module a unique experimental ID/version. P03 revision `exp01-p03-config@2-exp01-r2` makes candidate-specific reasoning conditional on sufficient evidence and explicitly requires INFORMATION_REQUIRED without inventing a candidate otherwise. The existing partial-fixture test confirms that P03 composes with INFORMATION_REQUIRED and preserves the system instruction; it does not test LLM compliance.

`profile_identities.json` records each module's canonical definition hashes, changed IDs/versions, profile hashes and prompt hashes. E05 grouping by the relevant definition ID/version now distinguishes the revised alternatives; `module_profile` also distinguishes full configurations. Earlier revisions with shared IDs must be grouped by profile hash, not old definition ID/version alone.

The composer renders the changed module ID and version in the prompt. Consequently P01 and P02 prompts change in their identity labels as well as carrying their earlier definition alternatives; P03 changes its label and candidate reasoning. `prompt_difference_verification.json` confirms that reverting those intended changes reproduces each prior profile prompt. The labels are visible to the model and are a possible comparison confound; their effect has not been measured.

Nine revised P01–P03 planned packets are in `runs/`; the three P00 packets remain in the parent `runs/` directory. All 12 experimental runs are blocked, none attempted or completed, and human review remains pending. `actual-attempts.json` and CSV contain zero attempted runs and null rates; `planning-only-by-profile.*` represent unrun preparation packets rather than observed response performance.

The channel evidence and limitations are in `channel/verification.md`; profile and packet verification is in `verification.json`. No production composer, collector, v4 schema or evaluation implementation was modified. No script was executed and no target was contacted.
