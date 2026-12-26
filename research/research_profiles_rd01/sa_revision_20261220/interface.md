# RD-03 shared decision interface — revised proposal for SA

Status: accepted for RD-04 and implemented for the opt-in VIPER offline path in `research_profiles/decision.py` and `standalone_patch_assist/profile_pipeline.py`. The technical acceptance gate remains blocked as recorded in [rd04_implementation.md](rd04_implementation.md). The path does not change the existing caller-selected `--strategy` path, EvidenceBundle, `PATCH_PROMPT_INPUT`, response schema, or production outcome contract.

## Pure profile function

```python
def decide(evidence_bundle: Mapping, controls: Mapping) -> DecisionResult: ...
```

The system selects the versioned profile and validates the bundle first. A profile reads a fixed evidence snapshot and controls; it cannot collect evidence, invoke an LLM, execute commands, alter controls, or mutate input. The orchestrator checks input hashes before and after the call. A research strategy can map to zero, one, or several proposed execution mechanisms. Research terms are never coerced into the four current VIPER mechanism IDs.

`DecisionResult` fields:

| Field | Meaning |
|---|---|
| `profile_id`, `profile_version` | Selected research identity |
| `research_strategy_id` | Paper term, or `null` if unresolved |
| `execution_mechanism_id` | Supported VIPER mechanism, or `null` unless uniquely selected |
| `status`, `reason` | Decision state and evidence-grounded explanation |
| `evidence_references` | Existing verified EvidenceBundle reference IDs only |
| `missing_requirements` | Predicates or prerequisites absent/unknown |
| `applied_rule_ids` | Approved deterministic rule IDs, empty when none |
| `alternatives` | Candidate strategy/mechanism pairs with their own reason and evidence references when multiple remain |

The adjacent immutable decision manifest records `definitions_sha256`, `mapping_sha256`, `rules_sha256`, EvidenceBundle SHA-256, controls SHA-256, decision-result SHA-256 and final prompt SHA-256. Keeping hashes in the manifest avoids widening the shared `DecisionResult` or frozen prompt contracts. No paper-derived rule is active until SA approves its version.

## Decision states

| Status | Meaning / prompt gate |
|---|---|
| `SELECTED` | One approved research strategy and one currently supported mechanism are applicable; only this state may enter the existing composer |
| `INSUFFICIENT_EVIDENCE` | Required facts are missing, stale, unverified, or unknown; return requirements, no fallback |
| `CONFLICTING_EVIDENCE` | Relevant facts conflict; preserve all source references, no fallback |
| `CONTROL_CONFLICT` | Explicit caller controls disagree with the selected profile/rule/mechanism; do not overwrite controls |
| `MULTIPLE_ALTERNATIVES` | More than one applicable route without an approved tie break; populate `alternatives` |
| `UNSUPPORTED_MECHANISM` | Research tactic is applicable, but no validated VIPER proposal/execution path exists |
| `NO_APPLICABLE_REMEDIATION` | Complete reliable evidence establishes no applicable approach; `NoSolu` remains representable with no script |
| `RULES_PENDING` | Definitions exist but selection rules have not been approved; no prompt generation through profile path |

The profile result is a **decision**, not an outcome. `REMEDIATED`, `MITIGATED`, `UNSUCCESSFUL`, `UNVERIFIED` are proposed research outcome states after an authorized attempt and its applicable verification. `REMEDIATED` requires post-state evidence that the target CVE was corrected or affected software removed plus identity/functional checks. `MITIGATED` requires evidence that relevant exposure or exploitability was reduced while vulnerable software may remain; a tactic name alone never establishes it. `UNSUCCESSFUL` requires an attempted action and failed applicable verification. Missing post-state or incomplete checks produce `UNVERIFIED`. These states remain in a research sidecar until SA approves production integration.

## Boundaries and compatibility

Validated collector snapshot → selected profile `decide` → system mapping/capability check → `PromptConfig(strategy=<supported mechanism>)` → existing `FIX_STRATEGY` + `CONTEXT` + `PROMPT_CONFIG` selection and composer → existing response validator. The profile cannot override the mechanism after this gate; LLM only proposes JSON and, when status supports it, a script. Profile-specific definitions/reason may need a new trusted prompt input or module binding. That is a shared contract decision for SA; do not inject research text as untrusted evidence or edit frozen schema before approval.

Legacy `generate --strategy ...` remains required and produces the accepted frozen prompt byte for byte. A future opt-in profile entry point must use the same verified bundle and controls, must not silently call the collector, and must emit a separate decision manifest. Profile switches may change research definitions, decision rules and selected mechanism; target/CVE, evidence bytes, user controls and response validation remain fixed. Existing `response_contracts.py:688-778` identity/evidence/script checks still apply. Unsupported D mechanisms cannot pass through an existing contract by relabeling.

Target layout after SA approval: `research_profiles/<profile>/{definitions.json,decision.py,mapping.json,references.md}` for `viper`, `self_patch`, `fixing_outside_the_box`, `ponta`, `death_is_not_the_end`. `decision.py` files will be created with their approved rules; empty executable stubs would imply a selector exists when it does not.
