# EXP-01 Pilot Report

**BLOCKED before inference.** Four profiles and 12 uniquely identified planned runs have been prepared using the frozen offline evidence snapshot. No run was attempted, completed or failed; all 12 are BLOCKED. No response exists for assessment, and all human evaluation remains pending.

P00–P03 use one accepted evidence bundle, controls, system-selected strategy, generation configuration and v4 schema. Every alternative modifies one designated module definition and its prompt differs from P00 only by that intended replacement. Definition coverage and actual generation artifacts are preserved per profile. P00's prompt uses the later response.txt instruction revision, not the original accepted offline prompt; default module values and evidence remain those of the accepted baseline.

`statistics/actual-attempts.json` and CSV summarize zero attempted runs, so their response and compliance rates are null. Files prefixed `planning-only` describe unrun preparation records and must not be interpreted as model performance. The generated E05 packets are prepared but do not contain response validation or human decisions.

See `experimental_design.md`, `definition_comparison.md`, `test_cases/test_case_manifest.json`, `run_manifest.json`, `environment_manifest.json`, `worker_reports/allocation.md`, `limitations.md` and `integrity_verification.json`. E01 offline regression was run without touching collector services or target systems: 33 passed, 70 subtests passed. No patch script was executed, no target interacted with, and no experimental LLM inference occurred.
