# RD-04 offline implementation review

Status: **implemented for offline review; technical acceptance blocked by the pre-existing legacy frozen-prompt mismatch**. No live inference, patch execution, exploit test, container action or production execution integration occurred.

## Delivered

| Deliverable | Evidence |
|---|---|
| Revised three-stage VIPER rule table | [viper_decision_table.md](viper_decision_table.md) separates strategy applicability, mechanism support and assembler-owned generation readiness. All four rule families are new `VIPER_EXTENSION` behavior. |
| Baseline profile and shared result | `research_profiles/decision.py`; `research_profiles/viper/{definitions.json,mapping.json,decision.py,references.md}`. `decide(bundle, controls)` is read-only and returns a versioned `DecisionResult`. |
| Opt-in integration | `standalone_patch_assist/profile_pipeline.py:53,120` validates the bundle, checks input hashes and cited reference IDs, checks the profile mapping, binds selected definition/reason within `FIX_STRATEGY`, and calls the existing composer/readiness path. `standalone_patch_assist/cli.py:72,207` adds `profile-generate`; `generate --strategy` and flag-based legacy invocation remain intact. |
| Offline decisions and prompts | [synthetic replay artifacts](rd04_offline_demo/README.md) record the pre-W02 decisions, prompts and content-hash manifests. See the dated replay correction below. |
| Research mapping correction | [44-row matrix](fob_capability_matrix.tsv) and [mapping note](fob_mapping_revision.md) allow conditional multiple mechanisms per tactic. FOB-19/25/26/28 remain deferred; FOB-35–44 retain distinct no-script meanings; FOB-14/22/33/34 remain `INSUFFICIENT_SOURCE`. |

The profile does not invoke the collector, LLM or executor. It does not change EvidenceBundle, the three-module layout, the v4 response schema or production outcome handling. `NO_APPLICABLE_REMEDIATION` remains representable in the shared interface, but the current evidence model does not establish a complete negative across all routes, so the baseline profile conservatively returns `INSUFFICIENT_EVIDENCE` instead of claiming no fix exists.

### W02 offline replay correction — 2026-12-20

The three archived synthetic demo bundles declare only `trivy-import` as their task provider. Current `decide(bundle, {})` requires scoped `package-context` provenance for `package.manager` and `package.installed_version` (`research_profiles/viper/decision.py:49-67`). All three archived decisions are stale under the revised rule. The original bundles, prompts, decisions and hashes are preserved.

| Archived case | Stored decision before W02 | Current offline replay |
|---|---|---|
| `complete/` | `SELECTED` | `INSUFFICIENT_EVIDENCE` |
| `incomplete/` | `SELECTED` | `INSUFFICIENT_EVIDENCE` |
| `unsupported/` | `UNSUPPORTED_MECHANISM` | `INSUFFICIENT_EVIDENCE` |

A separate synthetic dependency graph case without `source.path` now returns `SELECTED / DEPENDENCY_CHANGE`, and the existing assembler reports `INFORMATION_REQUIRED`. End-to-end composition remains blocked by `PATCH_PROMPT_INPUT schema validation failed: ['collected_facts', 'dependency', 'data', 'manifests']: [] is too short`. The assembler derives `manifests` from `source.path` (`standalone_patch_assist/assembler/core.py:702`), and the shared schema requires at least one item when `manifests` is present (`standalone_patch_assist/contracts/v1/patch-prompt-input.schema.json:207`). The shared contract has not been changed.

## RD-05/RD-06 preparation only

| Profile | Next capability work; no implementation in this change |
|---|---|
| Self-Patch | Keep Targeted Patching and Whole Upgrade distinct. Prepare evidence, transaction impact and post-state checks for OS package, language package and documented source install. Whole Upgrade needs explicit package-set scope and impact review. |
| Fixing Outside the Box | Prioritize version adjustment, configuration and permission changes, component removal, language-managed install and source build. Keep all 44 tactics; the four deferred and ten no-script cases remain distinct in the matrix. |
| Ponta | Initial scope is dependency remediation and candidate suitability. Defer the paper's AST code-status and construct-level reachability extensions; do not claim their conclusions from version metadata alone. |
| Death Is Not the End | Retain implicit update, explicit update and overwrite as poster-sourced modes. Full-paper interpretation and new rebuild capabilities remain deferred. |

## Verification

`./.venv/bin/python -m unittest discover -s standalone_patch_assist/tests -p 'test*.py'` ran 133 tests: **132 pass, 1 fails**. The 10 new profile tests cover all four routes, complete/incomplete generation evidence, subject binding, conflict and caller controls, supported plus unsupported alternatives, deterministic replay, input immutability, evidence-reference integrity, trusted definition binding, CLI output and unchanged response schema. Existing `test_response_contracts`, `test_modules` and `test_definition_alignment` ran 35/35 pass. No tests were excluded.

FA01 final acceptance distinguishes two immutable baselines. The stored P00-R01 bundle, generation config, module manifest and remediation controls are read unchanged for every replay. Historical source archive `research/viper_ra_runs/sa-offline-candidate-20261217T204100Z/source-snapshot.tar.gz` (SHA-256 `c23d08287bb6de7fcffb5d605aa3e4ee0cfa2afdc4a8993550dbf9eb51687a25`) reproduces the historical `final_prompt.txt` byte-for-byte, SHA-256 `371a8cba744b5d494186c0d0276828aa7f14c8cda9d5adf2fe0bff61fc4a4806`. Pre-RD-04 archive `research/research_profiles_rd01/source_backup_20261220.tar.gz` (SHA-256 `01d81c136ce45114eef7aec2a889a80b6083bc2df03c0dbfd0b2fc35dd3baa36`) produces exactly the same bytes as current `compose_validated_bundle` using those identical inputs, SHA-256 `83480963248f6f037af5e8afa1333152f34f1d14ef8396dbfc6557892f921f46`. Thus the current baseline derives from pre-RD-04 source, rather than a modified expected artifact or compatibility renderer. Its 624-character `OUTPUT REQUIREMENTS: ... response.txt` paragraph remains intact.

`./.venv/bin/python -m unittest standalone_patch_assist.tests.test_profile_pipeline.ViperProfileTests.test_legacy_frozen_prompt_is_byte_identical` passes (1 test, two source-snapshot subtests). The regression checks both full byte sequences and both output hashes; no historical artifacts were overwritten and no failures were skipped. The earlier 132/133 suite result above is historical; final integrated suite verification is reported separately.

## Remaining decisions and limits

1. **FA01 baseline distinction verified:** historical and current baselines now pass independent byte-identical replay gates; overall RD-04 acceptance still depends on the other final acceptance checks.
2. The current collector has no dedicated package-ownership or base-inheritance predicate. The baseline profile requires same-subject package/manager evidence; its base rule requires an image subject explicitly marked `role=base` and linked to the target, same-subject CVE evidence, and a matching requested/observed Dockerfile path. This is an offline `VIPER_EXTENSION` assertion, not independent verification of `FROM` contents; validate or extend lineage evidence before production use.
3. Existing `PACKAGE_CHANGE` command validation is OS-manager oriented. The historical EXP-01 snapshot reports manager `dpkg`, which does not itself establish a supported mutation command. The profile returns `UNSUPPORTED_MECHANISM` for that snapshot, without a prompt. pip/source build, Whole Upgrade, configuration, permission and component-removal capabilities remain RD-05/RD-06 preparation only.

The earlier [source impact assessment](report.md) and [shared interface specification](interface.md) remain the architecture reference. No alternative research profile decision module or capability extension was implemented.

## FA04 independent final offline verification — 2026-12-20

Targeted `./.venv/bin/python -m unittest standalone_patch_assist.tests.test_profile_pipeline`: **12/12 PASS**. Full existing `./.venv/bin/python -m unittest discover -s standalone_patch_assist/tests -p 'test*.py'`: **135/135 PASS**, no skips or expected failures. The 133-test result above is historical, not the final result.

The baseline test compares complete byte sequences from both pinned source snapshots. The incomplete dependency test independently requires `SELECTED`, `INFORMATION_REQUIRED`, no prompt and no final prompt hash; unrelated invalid config and bundle still raise errors. No source or shared-contract changes were made during FA04.

Current synthetic demo: [rd04_current_synthetic_fa03](rd04_current_synthetic_fa03/fixture_provenance.json). All 12 listed artifact hashes, base-fixture hash, exact fixture reconstruction, current manifest equality and final prompt byte equality passed independent replay. The refreshed fixture-source hash matches the final test source (`9af28529b560c3dc276b0bf80a8169370e1c9e72d7986ab9af8e51618e33c07e`); all 12 artifact hashes were rechecked successfully. Archived complete/incomplete prompt bytes still match their stored file hashes. The historical source replay gate also passed; the archived demo lacks a comprehensive immutable all-file manifest, so this does not establish unchanged bytes for every historical sidecar.

Only offline composition and tests ran; no inference, patch execution, scans or container actions.
