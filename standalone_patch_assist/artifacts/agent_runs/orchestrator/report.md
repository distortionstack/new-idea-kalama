# OpenCode Research Pipeline Orchestration Report

## Process execution

- CLI check: `command -v opencode && opencode --help` — exit `0`; `opencode run [message..]` is available.
- Agent B initial attempt: `opencode run "...Agent B baseline..."` — exit `1` because the sandbox blocked OpenCode's own `/home/distorion/.local/share/opencode/log/opencode.log` write. No result was accepted.
- Agent B baseline (read-only allowlist): `opencode run --pure "...Agent B, Independent Integration Tester, BASELINE only..."` — exit `0`. Captured at [baseline_readonly.stdout.log](/home/distorion/kalama-labs-area/new-idea-kalama/standalone_patch_assist/artifacts/agent_runs/integration_tester/baseline_readonly.stdout.log).
- Agent A fixer: `opencode run --pure "...Agent A, Implementation Bug Fixer..."` — exit `0`. Captured at [run.stdout.log](/home/distorion/kalama-labs-area/new-idea-kalama/standalone_patch_assist/artifacts/agent_runs/bug_fixer/run.stdout.log) with report [report.md](/home/distorion/kalama-labs-area/new-idea-kalama/standalone_patch_assist/artifacts/agent_runs/bug_fixer/report.md).
- Agent B post-fix (read-only allowlist): `opencode run --pure "...Agent B, Independent Integration Tester, POST-FIX verification..."` — exit `0`. Captured at [post_readonly.stdout.log](/home/distorion/kalama-labs-area/new-idea-kalama/standalone_patch_assist/artifacts/agent_runs/integration_tester/post_readonly.stdout.log).

The `--auto` retry was not used: broad automatic approval exceeded the read-only scope. The successful runs used explicit least-privilege permission rules; Agent B had edits denied and Agent A had edits limited to the scoped implementation/tests paths.

## Defects and changes

- D1 **fixed**: removed pilot-specific Debian Security Tracker checks. Generic CVE/package/version/release derivation and relation contract, provenance, content digest, and identity checks are in `standalone_patch_assist/assembler/authority.py:151-421`.
- D2 **fixed**: candidate correction now derives `vulnerability_id` from the finding canonical identity and validates candidate/finding binding before fetch at `standalone_patch_assist/assembler/relation_producer.py:143-220`.
- D3 **fixed in implementation**: `deb`/`dpkg` and `debian` aliases are normalized while real conflicts remain rejected at `standalone_evidence_collector/providers/adapters/component_identity/adapter.py:36-42,155-190`; component records retain PURL spelling while subject identity is canonicalized at `standalone_evidence_collector/service/acquisition_runtime.py:207-208,244`.
- D4 **not fixed**: namespaced Maven `PkgName` handling remains a latent, un-reproduced risk at `standalone_patch_assist/assembler/authority.py:587-593`; Agent B found no current real report to justify changing it.
- D5 **not fixed by scope**: VIPER's `dpkg` allowlist remains absent at `research_profiles/viper/decision.py:21,181`. Changing it would alter Decision Rules/Research Definitions, which was prohibited.

## Tests

- Agent A targeted tests: 55 tests, exit `0`.
- Agent A patch-assist suite: `./.venv/bin/python -m unittest discover -s standalone_patch_assist/tests -p 'test_*.py'` — 193 tests, `OK`, exit `0`.
- Agent A collector suite: `./.venv/bin/python -m unittest discover -s standalone_evidence_collector/tests -p 'test_*.py'` — 169 tests, `OK (skipped=3)`, exit `0`.
- Agent B post-fix independently reran both suites with `-v`; both exited `0`. The orchestrator rerun measured 193 patch-assist tests `OK` and 169 collector tests `OK (skipped=4)`. Three skips are unavailable preserved B03 artifacts (`standalone_evidence_collector/tests/integration/test_generic_acquisition_pipeline.py:28`); the fourth is the sandboxed local HTTP listener guard (`standalone_evidence_collector/tests/acquisition/test_package.py:135-136`).
- Regression coverage added/updated: `standalone_patch_assist/tests/test_debian_authority.py:94-286`, `standalone_evidence_collector/tests/providers/adapters/component_identity/test_component_identity.py:72`, and `standalone_evidence_collector/tests/service/test_acquisition_runtime.py:27`.

## Verified relations and evidence references

From the existing real CVE-2021-2163 bundle (not regenerated or overwritten):

- `finding.affects`: relation `4c7dd301-d048-49f4-a6a4-e30685c3b733`, evidence `da1bfd7a-2226-4ee3-b7f1-a7f0b21dd9fe`, method `trivy-json-pointer-v1`.
- `candidate.corrects`: relation `27210cad-d1a7-48ef-aa48-77b96f8c337c`, evidence `54554e8e-6220-4d9b-b873-ddb2fc1591e2`, method `debian-security-tracker-v1`.
- `candidate.compatible`: relation `ca81eba2-839f-48a5-b866-8d66fbb1a103`, evidence `afc2c044-3341-4283-aad6-3f63743e551d`, method `debian-package-metadata-v1`.

Independent non-CVE real artifact checks found two verified `finding.affects` relations: `3323b518-4c13-4541-835a-a27a8b3bf58e` (`669497e4-389b-47e8-ac3c-daf5cff7255f`) and `1b94cae7-8479-455c-8a1f-e86dd7dd9696` (`428143a6-c852-4d86-a6f9-ae54043f483d`).

## Decisions and prompts

For the existing CVE replay, Agent B independently confirmed:

- VIPER: `UNSUPPORTED_MECHANISM` (`VIPER-PACKAGE-01`)
- Self-Patch: `SELECTED`, `PACKAGE_CHANGE`, `SELF-OS-01`
- FOB: `MULTIPLE_ALTERNATIVES` (`FOB-01,03,31,21`)
- Ponta: `UNSUPPORTED_MECHANISM` (`PONTA-CANDIDATE-01`)
- Death Is Not the End: `INSUFFICIENT_EVIDENCE` (`DINE-MODE-01`)

Final prompt count is **1** at `standalone_patch_assist/artifacts/os-package-real-pilot-relations-v2/final_prompt_self_patch/final_prompt.txt`; generation readiness is `READY` and execution readiness is `HUMAN_APPROVAL_REQUIRED`.

## Remaining blockers and artifact caveat

- The historical CVE bundle still contains the pre-fix `PROVIDER_FAILED` ecosystem message at `standalone_patch_assist/artifacts/os-package-real-pilot-relations-v2/evidence_bundle.json:240-244,2088-2090`; it was intentionally not rewritten. D3 is verified at source/test level, not by a new real replay.
- D4 needs a current real namespaced-Maven Trivy report before changing authority semantics.
- D5 requires an explicit Decision Rules/Research Definitions decision and was left unchanged.
- No patch, exploit, LLM, container launch, or new vulnerability scan was run.

**Overall:** implementation fixes D1-D3 passed independent post-fix tests, but the orchestration result remains **FAIL** because D4 is unresolved and D5 is an explicit profile limitation.
