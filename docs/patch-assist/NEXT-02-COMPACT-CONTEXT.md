# NEXT-02 Compact Context

## Status

NEXT-02 core requirements are implemented and independently verified. The standalone Evidence Collector, Collector contracts, frozen v1 schemas, VIPER modules, and acquisition architecture were not redesigned or modified.

## Implemented

- Added versioned response contract: `standalone.patch-response/v2`.
- Added five LLM-facing contracts:
  - `RESPONSE_STRUCTURE`
  - `REMEDIATION_PLAN`
  - `EXECUTION_PLAN`
  - `EVIDENCE_AND_ASSESSMENT`
  - `VERIFICATION_PLAN`
- Added strategy profiles for:
  - `PACKAGE_CHANGE`
  - `DEPENDENCY_CHANGE`
  - `ARTIFACT_REPLACEMENT`
  - `BASE_IMAGE_CHANGE`
- Added ecosystem-aware execution contexts and effective-control rules.
- Added static syntax/policy validation without script execution.
- Rejects empty scripts, null/invalid candidates, unsupported interpreters or contexts, invalid evidence references, and conditional mutation before preflight.
- Supports valid non-executable `INFORMATION_REQUIRED` responses.
- Preserves prompt budget and essential evidence projection.

## Main source files

- `standalone_patch_assist/response_contracts.py`
- `standalone_patch_assist/composer.py`
- `standalone_patch_assist/formatting/formatter.py`
- `standalone_patch_assist/tests/test_response_contracts.py`

## Replay outputs

Root: `standalone_patch_assist/artifacts/next-02/continuation/`

- `B01/`: `PACKAGE_CHANGE`, `PATCH_GENERATION`, 26,586 chars.
- `B02/`: `ARTIFACT_REPLACEMENT`, `INFORMATION_REQUIRED`, 14,464 chars.
- `B03/`: `DEPENDENCY_CHANGE`, `PATCH_GENERATION`, 21,236 chars.

Each case contains the final prompt, EvidenceBundle, PATCH_PROMPT_INPUT, readiness, effective controls, contract configuration, strategy/ecosystem profiles, response schema, and acceptance report.

## Verification

- Patch-assist tests: 88 passed.
- Evidence Collector tests: 158 passed, 1 skipped.
- Positive response validation: all four strategy profiles passed.
- Negative validation: empty script, null candidate, unsupported interpreter/context, invalid evidence reference, and missing conditional preflight all rejected.
- Independent acceptance audit: `PASS_WITH_B02_INFORMATION_REQUIRED`.
- No script, exploit, patch, container mutation, or external LLM was executed.

## Genuine limitation

B02 remains `INFORMATION_REQUIRED` because preserved evidence does not contain `affected component location`. It was not forced to `READY`.

## Source diff limitation

`standalone_patch_assist` is an untracked directory, so no VCS unified diff exists. Details are recorded in:

`standalone_patch_assist/artifacts/next-02/continuation/source_diff.json`

## Next safe action

Use the exported B01/B03 prompts for LLM response evaluation. Supply verified B02 component-location evidence before evaluating executable artifact replacement generation.
