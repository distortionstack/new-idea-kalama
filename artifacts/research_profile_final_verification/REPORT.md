# Final Source Code Verification — Ponta & Death Is Not the End

## Verdicts

| Profile | Primary verdict | CASE-01 prompt? | Code change needed? |
|---|---|---|---|
| Ponta | `CORRECT_AS_IMPLEMENTED` | No | No |
| Death Is Not the End | `CORRECT_AS_IMPLEMENTED` | No | No |

`CORRECT_AS_IMPLEMENTED` means the current behavior matches the active limited
rules and available verified evidence. It does not claim full fidelity to
unavailable primary research.

## Ponta

CASE-01 has verified `finding.affects`, `candidate.corrects`, and
`candidate.compatible`. `ponta/decision.py:68-93` resolves those relations in
the scoped finding/component context and records a candidate as controlled
only when the affected component also has `source.path` plus `component.purl`
or a bound `dependency.graph`. Exactly one correction/compatibility candidate
exists, but it is not in `controlled`; lines 111-117 therefore return
`UNSUPPORTED_MECHANISM` with `dependency manifest/source control evidence`.
The existing CASE-01 result records that exact reason and no execution
mechanism at
`artifacts/research_profile_pilot_revalidation/case01_replay/ponta/out/decision_result.json`.

The active definition is an extension, not a claim about the paper's full
algorithm: `research_profiles/ponta/definitions.json:63-67` requires a unique
candidate with correction and compatibility evidence and says
`DEPENDENCY_CHANGE` is mapped only with manifest/source control evidence.
`mapping.json:4-16, :30-37` agrees. `references.md:14-17` labels the dependency
mapping and limited selection gate `VIPER_EXTENSION`; it also states that
vulnerable-code status and reachability work remain deferred. The manifest /
source gate is therefore an implementation-added evidence constraint of the
active extension, not a verified original-paper requirement. The primary
research source is identified as a paper in the profile references, but its
full decision procedure is not established by these artifacts; research
fidelity is `NOT_VERIFIED` beyond the documented derived scope.

`UPDATE_SUITABILITY → DEPENDENCY_CHANGE` is mapped consistently in
`mapping.json:4-16`; the failure happens because the mapping condition is not
satisfied, not because mapping is broken. `UNSUPPORTED_MECHANISM` is correct:
candidate suitability is evidenced, but the active mapping's required
dependency control is absent. This is not a global implementation gap. The
implementation supports a positive route when the required control exists;
it does not unnecessarily exclude a case that meets its stated limited rule.

## Death Is Not the End

`definitions.json:10-28` identifies the remediation unit as a vulnerable
component in a chronological image lineage and defines `IMPLICIT_UPDATE`,
`EXPLICIT_UPDATE`, and `OVERWRITE`. The same three modes appear in
`mapping.json:4-24`. Only `EXPLICIT_UPDATE → BASE_IMAGE_CHANGE` has an active
execution mapping (`mapping.json:5-17`); implicit update and overwrite have no
execution mechanism (`mapping.json:5-9, :18-24`). `definitions.json:43-53` and
`references.md:7` explicitly label the active selector as a limited
`VIPER_EXTENSION`, document the RD-06 rebuild/overwrite capability gaps, and
note that the full paper was unavailable. Research fidelity is
`NOT_VERIFIED` beyond the cited poster extraction and recorded extension.

For `IMPLICIT_UPDATE`, code first needs verified target image lineage
(`decision.py:61-68`), then a chronological same-tag patched-base route,
candidate applicability, and compatibility (`:86-111, :129-136`). When those
facts establish applicability, it returns `UNSUPPORTED_MECHANISM`, because
the original-context rebuild mechanism is deferred (`:129-134`). When they
are absent, it returns `INSUFFICIENT_EVIDENCE` (`:135-136, :166-176`).
CASE-01 has no verified `image.derived_from` lineage, no patched-base
chronology, and no corresponding candidate-to-image relations. Its replay
therefore correctly returns `INSUFFICIENT_EVIDENCE` with
`evidence required for IMPLICIT_UPDATE`, recorded at
`artifacts/research_profile_pilot_revalidation/case01_replay/death_is_not_the_end/out/decision_result.json`.

Lineage is not demanded for every strategy: it is used by implicit and
explicit base-image paths, while overwrite has a separate target-context
route (`decision.py:77-111, :150-158`). The explicit route additionally needs
Dockerfile/build context and compatible patched-base evidence (`:138-148`).
This matches the documented strategies and current execution mappings. Since
CASE-01 fails before establishing applicability, the observed status is
evidence-blocked rather than proof of an unsupported execution mechanism.

## Tests and replay evidence

Existing tests cover positive and negative behavior but mostly use synthetic
fixtures: Ponta tests a selected dependency-controlled case, absent control,
ambiguous scope/candidates, wrong candidate/context, and unverified relation
(`standalone_patch_assist/tests/test_profile_ponta.py:14-97`). Death tests a
positive explicit update, invalid lineage chronology/binding, missing
compatibility, and absence of lineage (`standalone_patch_assist/tests/test_profile_death.py:14-80`). These establish implementation behavior, not research truth. The current test suite does not directly assert a positive implicit-update `UNSUPPORTED_MECHANISM` case or separately label all three eligibility classes; the source definitions and mappings explicitly show the relevant capability gap. No test changes were made.

Targeted tests executed:

```text
./.venv/bin/python -m pytest -q standalone_patch_assist/tests/test_profile_ponta.py standalone_patch_assist/tests/test_profile_death.py standalone_patch_assist/tests/test_profile_pipeline.py
37 passed, 10 subtests passed
```

The read-only CASE-01 CLI replays are the existing artifacts under
`artifacts/research_profile_pilot_revalidation/case01_replay/`. Ponta has no
prompt because it did not select an execution mechanism. Death has no prompt
because evidence did not establish an applicable mode. No source or evidence
was changed and no LLM was invoked.

## Decision

CASE-01 can be closed as an expected non-prompt outcome for these two
profiles. The LLM pilot can proceed with the prompts from profiles that are
`SELECTED` and `READY`; record Ponta and Death as definition/evidence-limited
non-prompts. Freeze these two Decision Rules for the pilot. No rule correction
is justified by this verification.
