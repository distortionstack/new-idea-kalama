# Evidence binding audit and replay

Replay input: `standalone_patch_assist/artifacts/ec-fix-01/B02_ARTIFACT_REPLACEMENT/evidence_bundle.json`; controls `{}` for all profiles. The source file SHA-256 before and after replay was `5097f2680733a5acc3eade8b5905d7658dd3b53bcee6204a2e492f05b9b60584`. Per-profile decisions and manifests are in sibling directories. No prompt was produced.

The before statuses below are those supplied in the task's previous RCA; Self-Patch, FOB, Ponta, and Death were also observed before their audit changes using empty controls. The historical comparison's original controls and output artifacts have not been independently verified.

| Profile | Before | After | Interpretation |
| --- | --- | --- | --- |
| VIPER | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE | Vulnerability proposal now resolves to the component when unambiguous. No mechanism is established for the affected subject. Other proposal predicates need follow-up. |
| Self-Patch | NO_APPLICABLE_REMEDIATION | NO_APPLICABLE_REMEDIATION | Cross-subject package evidence is no longer treated as component ownership. Separate-subject relations are not consumed and the existing fixed-candidate availability gate remains defective. |
| Fixing Outside the Box | MULTIPLE_ALTERNATIVES | MULTIPLE_ALTERNATIVES | FOB-21, FOB-23, FOB-31 are returned without supported execution mechanisms. Some combine evidence across unproven subjects; the result is not validated applicability. |
| Ponta | INSUFFICIENT_EVIDENCE | INSUFFICIENT_EVIDENCE | Compatibility evidence is missing. The code's claim of a correction candidate is itself unverified: it treats a fixed-version string as a candidate and an arbitrary constraint as compatibility. |
| Death Is Not the End | MULTIPLE_ALTERNATIVES | MULTIPLE_ALTERNATIVES | IMPLICIT_UPDATE and OVERWRITE have no supported execution mechanisms. Image identity is incorrectly interpreted as lineage and location may come from an unrelated subject; applicability is unverified. |

## Changes and remaining defects

- `research_profiles/viper/decision.py`: resolve `vulnerability.id` observation proposals using the existing unambiguous identity resolver. Regression coverage in `standalone_patch_assist/tests/test_profile_pipeline.py`. See `research_profiles/VIPER_SUBJECT_BINDING_FOLLOWUP.md` for other predicates.
- `research_profiles/self_patch/decision.py`: bind component ownership and remediation evidence to an unambiguous affected component. Regression coverage in `standalone_patch_assist/tests/test_profile_self_patch.py`. Cross-subject relations are not yet handled. A referenced fixed version alone can still yield `SELECTED` without candidate availability; positive binding tests do not validate that separate gate.
- FOB, Ponta, and Death production code was not changed: the available relation contract does not yet demonstrate how to bind all necessary entities without guessing. Expected-failure regressions in their `test_profile_*.py` files expose the defects. A fourth expected-failure test records Self-Patch's availability defect.

## Blockers

- **IMPLEMENTATION_DEFECT**: Self-Patch can accept a fixed version without verified candidate availability; FOB can combine unrelated artifact and location evidence; Ponta treats arbitrary constraints as candidate compatibility and can treat a multi-version string as a single candidate; Death treats image reference plus digest as lineage and can use unrelated location evidence. Self-Patch does not consume explicit cross-subject relations.
- **MISSING_EVIDENCE**: the replay bundle is PARTIAL and contains no populated fact relations, verified candidate availability, dependency graph, or candidate compatibility evidence. It does not prove a particular finding-to-instance or candidate applicability relation.
- **PROFILE_RULE_LIMITATION**: FOB and Death have no approved selector for independently applicable alternatives; several modes have no supported execution mechanism. These limitations do not validate the current alternatives.
- **UNVERIFIED**: impact of other VIPER subject proposals; relation semantics required to connect different subjects; historical comparison input controls.

Verification: `./.venv/bin/python -m unittest discover -s standalone_patch_assist/tests` ran 168 tests: OK with 4 expected failures, representing unresolved defects, not passing regressions. Replay completed for five profiles; no exploit, scan, LLM, or patch execution was performed. No research definitions, taxonomy files, or historical artifacts were edited. Full acceptance is not met while the four defects remain.
