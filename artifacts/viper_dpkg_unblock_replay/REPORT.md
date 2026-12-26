# VIPER dpkg Package-Change Unblock

Final status: `REVIEW_PENDING`

This change implements the research-owner-approved interpretation without
changing the EvidenceBundle, Composer, Response Validator, production patch
execution, or any other Research Profile.

## Changed files

- `research_profiles/viper/decision.py:21-23` — add `dpkg` to the system-managed package identity set. The decision now records `apt/repository metadata or package transaction evidence` as an execution prerequisite and states that `dpkg` does not prove it (`:263-272`).
- `research_profiles/viper/definitions.json:13-17` — document ownership identity, research strategy, and separate execution readiness.
- `research_profiles/viper/references.md:10-16` — document the same package-change boundary and non-authorizing prompt behavior.
- `standalone_patch_assist/tests/test_profile_pipeline.py:125-135` — positive `dpkg` selection and negative conflicting-control regressions.

The four parent `FIX_STRATEGY` categories and subclasses are unchanged.

## Before / after

Before, `_OS_MANAGERS` excluded `dpkg`, so a verified Debian package could be
observed but had no execution mechanism. With `fix_strategy=PACKAGE_CHANGE`,
VIPER returned `CONTROL_CONFLICT` (`research_profiles/viper/decision.py:21,
:181-182, :249-256`).

After, `dpkg` selects `PACKAGE_CHANGE` while retaining an explicit unresolved
execution prerequisite:

```text
status: SELECTED
research_strategy_id: PACKAGE_CHANGE
execution_mechanism_id: PACKAGE_CHANGE
missing_requirements: [apt/repository metadata or package transaction evidence]
```

No code treats `dpkg` as `apt`, and no code authorizes package installation or
upgrade. Existing Self-Patch/FOB candidate-correction and compatibility gates
remain unchanged; their negative regressions continue to reject missing
candidate evidence.

## Fresh normal-CLI replay

Input was not modified:
`artifacts/fresh_replay_cve_2021_2163/collection/evidence_bundle.json`.
Outputs are isolated under:
`artifacts/viper_dpkg_unblock_replay/authority/`.

Commands (all exit code `0`):

```text
./.venv/bin/python -m standalone_patch_assist.cli profile-generate --bundle artifacts/fresh_replay_cve_2021_2163/collection/evidence_bundle.json --profile viper --controls '{"fix_strategy":"PACKAGE_CHANGE"}' --output-dir artifacts/viper_dpkg_unblock_replay/authority/viper
./.venv/bin/python -m standalone_patch_assist.cli profile-generate --bundle artifacts/fresh_replay_cve_2021_2163/collection/evidence_bundle.json --profile self_patch --controls '{"fix_strategy":"TARGETED_OS_PACKAGE","component_origin":"OS_PACKAGE","fix_source":"PACKAGE_REPOSITORY","fix_selection_policy":"MINIMUM_FIXED"}' --output-dir artifacts/viper_dpkg_unblock_replay/authority/self_patch
./.venv/bin/python -m standalone_patch_assist.cli profile-generate --bundle artifacts/fresh_replay_cve_2021_2163/collection/evidence_bundle.json --profile fixing_outside_the_box --controls '{"fix_strategy":"FOB-31","component_origin":"OS_PACKAGE","fix_source":"PACKAGE_REPOSITORY","fix_selection_policy":"MINIMUM_FIXED"}' --output-dir artifacts/viper_dpkg_unblock_replay/authority/fixing_outside_the_box
```

Host Authority used the existing allowlisted sources. The first unprivileged
attempt could not independently verify `trust=unknown` sources in the sandbox;
the replay above was run read-only with the approved Host Authority network
access. No scanner, LLM, patch, or exploit was run.

| Profile | Decision | Research strategy | Execution mechanism | Readiness | Final prompt SHA-256 |
|---|---|---|---|---|---|
| VIPER | `SELECTED` | `PACKAGE_CHANGE` | `PACKAGE_CHANGE` | `READY` / `PATCH_GENERATION` | `18859512455846f186b9f29cf347a08e9f1832e121adaf113cb398238cb231d4` |
| Self-Patch | `SELECTED` | `TARGETED_OS_PACKAGE` | `PACKAGE_CHANGE` | `READY` / `PATCH_GENERATION` | `e3cc6dfa1d1c3bd3f47bd868e4848d7df1dba09bde4b48325e67cb8e8920297c` |
| FOB | `SELECTED` | `FOB-31` | `PACKAGE_CHANGE` | `READY` / `PATCH_GENERATION` | `dcfc32b50bfd6e67e3787d3f18e8b747ce09e8846b3c935b736ab15bf2b65dfe` |

Final prompt file hashes are the values above. Decision manifests are stored
at the corresponding output paths; their SHA-256 values are:

- VIPER: `49c65c876b9b9a98025dbca6fda38d813a93fdbab0f8e244ba6d77570eef2b73`
- Self-Patch: `5ac73f5cf0a7c7242b6f3ce70f5e9ab5f081db38c42e0d0c66d7ab3d82269a40`
- FOB: `e3aea1e0c6576a156248a33ebdd4180ae93ba6872a51b7573962aee6258d66c9`

All three prompts preserve the normal response contract. VIPER's prompt
contains the decision text that `apt`, repository, and transaction readiness
remain unverified; execution readiness remains `HUMAN_APPROVAL_REQUIRED`.

## Regression results

Targeted:

```text
./.venv/bin/python -m pytest -q standalone_patch_assist/tests/test_profile_pipeline.py standalone_patch_assist/tests/test_profile_self_patch.py standalone_patch_assist/tests/test_profile_fob.py standalone_patch_assist/tests/test_profile_dispatch.py
45 passed, 10 subtests passed
```

Full relevant suites:

```text
./.venv/bin/python -m pytest -q standalone_patch_assist/tests standalone_evidence_collector/tests
520 passed, 4 skipped, 161 subtests passed
```

The existing negative tests for missing candidate availability/correction and
compatibility remain passing in `test_profile_self_patch.py`; non-Debian
manager behavior and conflicting strategy controls remain covered by the VIPER
pipeline tests.

## Remaining execution prerequisites

`dpkg` proves system-package ownership and is enough for VIPER applicability.
It does not prove that `apt`, repository metadata, package transaction support,
or a safe upgrade execution path is available. Those prerequisites must be
verified separately before any human-approved execution. This task did not
change production execution and did not self-approve the generated prompts.
