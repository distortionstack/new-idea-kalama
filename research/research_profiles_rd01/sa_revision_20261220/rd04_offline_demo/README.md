# RD-04 offline replay artifacts

All three EvidenceBundles here are **synthetic test evidence** derived from `standalone_evidence_collector/fixtures/valid/complete_partial_bundle.json` with substituted observations and a recomputed bundle digest. They are not historical research findings, a live scan, an inference run, or evidence that any vulnerability was remediated.

| Case | Decision | Existing assembler readiness | Output |
|---|---|---|---|
| `complete/` | `SELECTED` / `PACKAGE_CHANGE` | `PATCH_GENERATION` | Decision sidecars and composed prompt |
| `incomplete/` | `SELECTED` / `PACKAGE_CHANGE` | `INFORMATION_REQUIRED` | Decision sidecars and composed prompt |
| `unsupported/` | `UNSUPPORTED_MECHANISM` / no execution mechanism | Not assessed | Decision sidecars only; no prompt or script |

Each case records an EvidenceBundle, explicit `controls.json`, `decision_result.json` and `decision_manifest.json`. Selected cases also use the existing generation output writer. No generated script was executed. The manifest hashes definitions, mappings, decision rules, orchestrator, composer, bundle, controls, result and prompt for offline replay. `prompt_sha256` covers the composed prompt text; `final_prompt_file_sha256` covers the `MODE:` wrapper and text saved in `final_prompt.txt`.
