# Markdown response prompt revision

Version: `response-markdown-instructions-v1` (artifact label; the v4 schema is unchanged). Generated through the CLI from the accepted offline baseline evidence, modules, controls and generation configuration. This is a new prompt, not the accepted baseline or a new inference result.

- Persisted `generation/final_prompt.txt` SHA-256: `7a7996f1310086fc7fa0bcbc33d5abc06d695861cd736551be20371f2582114a`
- Composer prompt body SHA-256 (`module_manifest.json`): `4256b02c73414dde0e61ff3c6727d13cde2e2ce1631932049dd05aa997f58d3d`
- Baseline persisted prompt SHA-256: `371a8cba744b5d494186c0d0276828aa7f14c8cda9d5adf2fe0bff61fc4a4806`

The generated prompt differs from the baseline by the shared output-format instruction; the saved response schema, contract configuration, evidence bundle and prompt input match the baseline bytes. The original baseline and exploratory results remain preserved. `source-before/` contains the source files before this revision.

E01 replay recomposes with the currently installed composer and compares exact prompt bytes. Consequently, replaying the original baseline with the revised composer fails that comparison; historical normalized packets were produced and validated with the original composer before this change. The baseline's `source-snapshot.tar.gz` preserves its original source for reproducible historical replay. Do not overwrite the historical manifest or prompt.

Regression: `194 passed, 2 deselected, 194 subtests passed` for `standalone_patch_assist/tests research/viper_e01` with the two collector-execution tests excluded. No LLM inference or script execution was performed.
