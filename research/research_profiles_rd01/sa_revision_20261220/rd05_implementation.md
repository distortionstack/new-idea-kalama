# RD-05 implementation report — 2026-12-20

Status: **implemented and offline-verified**. No live inference, scanner run, exploit test, patch execution, container action, production deployment, credential exposure, shared-schema change or commit occurred. Historical artifacts under [rd05_offline](rd05_offline/) were not overwritten.

## Delivered

| Area | Evidence |
|---|---|
| Deterministic alternative decisions | `research_profiles/self_patch/decision.py`, `research_profiles/fixing_outside_the_box/decision.py`, `research_profiles/ponta/decision.py`, `research_profiles/death_is_not_the_end/decision.py`. All locally designed selectors are `VIPER_EXTENSION`; no unconditional `RULES_PENDING` remains. |
| Versioned definitions and mappings | `definitions.json`, `mapping.json`, `references.md` in each of the four profile directories. Profile version is `1.0.0`. FOB rule statuses distinguish `ACTIVE_LIMITED`, `UNRESOLVED`, `DEFERRED` and `NOSCRIPT_ONLY`. |
| Evidence integrity | `research_profiles/decision.py:conflict_references` checks conflicts on every predicate used by the alternative profiles, including predicates outside the baseline VIPER conflict set. Every decision cites only registered evidence references. |
| Offline integration | `standalone_patch_assist/profile_pipeline.py` validates immutability, profile identity/version, mapping permission, evidence-reference scope, and trusted FIX_STRATEGY binding before the existing composer runs. Shared schemas, orchestrator and response contract are unchanged. |
| Tests | New `AlternativeProfileTests` plus corrected stale dispatch/profile tests in `standalone_patch_assist/tests/`. Tests use only synthetic facts from the frozen EvidenceBundle `Predicate` enum. |
| Offline artifacts | [rd05_implementation_offline](rd05_implementation_offline/) contains 10 synthetic cases, decision sidecars, prompts only for selected-and-ready cases, `fixture_provenance.json`, `rd06_capability_gaps.md`, `replay_verification.json` and `artifact_hashes.json`. |

## Supported rules

- Self-Patch: `SELF-WHOLE-01`, `SELF-OS-01`, `SELF-PIP-01`, `SELF-SOURCE-01`. Only `TARGETED_OS_PACKAGE` maps to the existing conditional `PACKAGE_CHANGE` mechanism.
- FOB: `FOB-01–13`, `FOB-15–18`, `FOB-20–21`, `FOB-23–24`, `FOB-27`, `FOB-29–32` give evidence-bound applicability. Conditional existing routes are limited to `FOB-01–04` and `FOB-31`. Multiple applicable tactics remain alternatives without an invented tie-break.
- Ponta: `PONTA-CANDIDATE-01` selects `DEPENDENCY_CHANGE` only when one corrected, compatibility-evidenced candidate has manifest/source control. Multiple eligible candidates remain `MULTIPLE_ALTERNATIVES`.
- Death: `DINE-MODE-01` maps verified `EXPLICIT_UPDATE` to `BASE_IMAGE_CHANGE`. `IMPLICIT_UPDATE` and `OVERWRITE` remain unsupported pending RD-06 capabilities. EOL labels are outside the frozen predicate set and are not selectors.

Missing evidence, conflicting evidence, caller-control conflicts, multiple alternatives, unsupported mechanisms and no-script/no-applicable outcomes remain distinct. The four stale tests that expected every alternative profile to return `RULES_PENDING` were replaced with assertions on the implemented evidence-based states; their immutability and fail-closed checks remain.

## Verification

- `./.venv/bin/python -m unittest standalone_patch_assist.tests.test_profile_pipeline`: **23/23 PASS**.
- `./.venv/bin/python -m unittest discover -s standalone_patch_assist/tests -p 'test*.py'`: **160/160 PASS**, including the unchanged VIPER frozen-prompt replay gate.
- `./.venv/bin/python -m unittest tests.unit.test_openai_compatible tests.unit.test_guidance tests.unit.test_resolver_llm_field_scheduling tests.unit.test_resolver_llm_candidate_binding`: **29/29 PASS**. A pre-existing mocked `HTTPError 503` tempfile `ResourceWarning` appears; no test failed.
- Offline artifacts: **86/86 hashes match**, **10/10 replay cases byte-equivalent**, **10/10 evidence bundles validate against the authoritative frozen EvidenceBundle schema**.
- No live calls were made. No secrets, `.env` files, authorization headers or provider keys were read or written.

## Remaining RD-06 work and limitations

- Self-Patch whole-upgrade, pip and source-build execution; broad transaction validation; any tie-break between applicable approaches.
- FOB source-patch, config/permission, removal, restore, branch, preprocessing, rebuild, reproduction and loader contracts. `FOB-14/22/33/34` remain `UNRESOLVED`; `FOB-19/25/26/28` remain `DEFERRED`; `FOB-35–44` remain non-script outcomes.
- Ponta fix-commit AST code status, vulnerable-construct reachability, ranking weights, thresholds and tie-breaks. Version metadata and network reachability are not proof of remediation.
- Death original Dockerfile/build-context equivalence, same-tag lineage rebuild for `IMPLICIT_UPDATE`, an approved `OVERWRITE` mechanism, full-paper page mapping and multi-mode tie-break.
- The offline artifacts are synthetic. They prove deterministic decision/prompt behavior but do not prove that a real collector produced the ownership, lineage or compatibility facts.
