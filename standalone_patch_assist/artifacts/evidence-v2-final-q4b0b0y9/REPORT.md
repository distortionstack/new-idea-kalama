# Evidence Contract v2: implementation and replay

This replay uses `standalone_patch_assist/artifacts/ec-fix-01/B02_ARTIFACT_REPLACEMENT/evidence_bundle.json` and empty controls for every profile. `v2_input.json` is a new v2 serialization of the same real v1 evidence with a new bundle ID and digest. It is not a new acquisition: no observation, fact, relation, or verification was added. Source SHA-256 before and after matches in `summary.json`.

Both inputs validate and resolve 43 observations, zero facts, and zero verified v2 relations. Resolution can read the input; it cannot establish missing relation chains. No profile selected an execution mechanism or produced a prompt. `summary.json` and the per-profile decision files preserve the exact evidence references and missing requirements returned by the implementation.

| Profile | Before this change | After, legacy and v2 | Explanation |
| --- | --- | --- | --- |
| VIPER | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE | No mechanism evidence is bound to the affected component. |
| Self-Patch | NO_APPLICABLE_REMEDIATION | NO_APPLICABLE_REMEDIATION | No approved approach is established for this evidence; no candidate availability was collected. |
| Fixing Outside the Box | UNSUPPORTED_MECHANISM | INSUFFICIENT_EVIDENCE | The earlier FOB-23 result treated unrelated digest/location as a prior artifact. The input has no verified prior-artifact relation. |
| Ponta | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE | Candidate correction and dependency-context compatibility are not established. |
| Death Is Not the End | MULTIPLE_ALTERNATIVES | INSUFFICIENT_EVIDENCE | Image identity alone is no longer treated as verified base-image lineage and no candidate/image correction chain is evidenced. |

## Implementation

- `standalone_evidence_collector/contracts/v2/`: separate v2 schemas and documented typed relations; the existing v1 freeze remains intact.
- `standalone_evidence_collector/validation/core.py`: v2 schema and cross-record checks for endpoints, references, provenance, attempts, key binding, status conflicts, and contract versions.
- `standalone_patch_assist/assembler/resolution.py`: separate observations/facts/relations, scope verified v2 relations and candidate-availability observations, and never promote v1 relations.
- `research_profiles/`: five consumers use the relevant v2 evidence. Self-Patch requires corrected candidate availability and compatibility; FOB-23 requires prior artifact bound to the affected instance; Ponta binds correction and compatibility to the same candidate/context; Death checks image lineage, corrected candidate, temporal supersession and image compatibility; VIPER can resolve a finding-to-component relation. Multiple/ambiguous targets are not silently reduced to the first instance.
- `standalone_patch_assist/contracts/v1/patch-prompt-input.schema.json`: accept `FINDING` identities in prompt input; this is a different contract from the frozen Collector Evidence Contract v1.

Regression: `./.venv/bin/python -m unittest discover -s standalone_patch_assist/tests` ran 180 tests, all passed; `./.venv/bin/python -m unittest discover -s standalone_evidence_collector/tests` ran 162 tests, all passed, four skipped. The four defect-specific expected failures are now ordinary tests. Positive v2 fixtures are synthetic test inputs and are not experiment evidence.

## Remaining limitations

- The real legacy bundle lacks verified candidate correction, availability, compatibility, prior-artifact provenance and chronological image lineage. No new acquisition was performed and no verified relation was inferred from identity or fixed version.
- Candidate-availability acquisition exists, but no verified v2 relation producer was established for candidate correction, context compatibility, prior-artifact provenance or chronological patched image lineage. A provider should only be implemented against an actual source and verification method; no source was demonstrated in this task to substantiate those assertions for this image.
- Relation `VERIFIED` and its method are assertions tied to registered source, acquisition and scoped attempt; source `trust` is metadata. There is no independent verifier or configured authority policy proving the truth of a provider's assertion. The schema and resolver therefore cannot guarantee semantic truth against a falsely trusted producer. Treat that as a provenance/operational gap, not as evidence of a successful remediation.
- The four skipped collector tests were not exercised. No patch, exploit, scan, container action, or LLM was run. No historical evidence or research definition/taxonomy was edited.
