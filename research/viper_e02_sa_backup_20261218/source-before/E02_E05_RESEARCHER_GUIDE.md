# E02–E05 — Evaluation Support Tool

## Scope, identities and preservation

E02 extends E01 in `research/viper_e01/`. The original E01 record format, historical records, baseline, collector and v4 response validator remain available. E05 creates separate packets; it does not execute proposals or call an LLM. Its assessment records do not assert remediation success.

- Checklist `e02-checklist/v1`: `e02_checklist.json`; SHA-256 of canonical UTF-8 JSON (sorted keys, compact separators) `16eaeda0200f403e4df0487cdb557786d0bffc0a9e6e1d0952ab5a935a2f4f5e`.
- Human assessment contract `viper.e02-human-assessment/v1`: `e02_contract.py`; SHA-256 of file bytes `ce51c4c8fff767976f1e6292160f04a982aacd0c3fb1ac6b17eae33fb509b33b`.
- Record schema `viper.e05-record/v1`: `e05_record.schema.json`; SHA-256 of file bytes `7439e9c00e6349b00a675bf39d874371105e75cb3f0e02f03b6f51dca6349e51`. Schema provides the top-level shape; `verify_record` and E02 assessment validation enforce additional invariants. Records bind the exact schema, contract, checklist, E01 artifacts and static assessment hashes.

## Checklist and static specification

The checklist supplies descriptions, evidence, responsibility, PASS, FAIL and NOT_APPLICABLE rules for response contract, evidence traceability, requirements and limitations, verification boundary, and eight command criteria. It records structural, semantic and empirical dimensions. Evidence insufficiency remains PENDING_REVIEW. A required but missing script is a failure, never NA. Two independent researchers decide semantic criteria; the code cannot prove their independence or truth of citations.

`e03_static.assess_static` reports syntax observations using `/bin/sh -n`, `/bin/bash -n`, or Python AST; shell commands are not executed. It flags a declared context outside the allowed strategy profile, conflict with SET fix-source control, unrelated metadata components, visible identity/version literals, and limited textual indicators of possible unrelated changes. A missing required script is ERROR; a no-script state may be NOT_APPLICABLE. These observations are conservative, do not prove environment applicability, version availability, complete command semantics, script safety, or patch success. The existing v4 validator also performs its own deterministic checks; it is unchanged.

E05 keeps the E01 parser/validator assessment, the raw response, optional separately provided normalized response, and human decisions separate. Parser failure leaves static values UNKNOWN, but a researcher can review inspectable raw content without altering the parser observation. Normalization requires original raw, normalized file and operator provenance; this workflow does not perform or certify the transformation.

## Researcher workflow

Use a fresh output directory. For a raw response:

```bash
./.venv/bin/python -B -m research.viper_e01.e05_workflow import-response \
  --generation-dir path/to/generation --response path/to/response.txt \
  --output-dir path/to/new-packet --kind RAW --origin RESEARCH \
  --experiment experiment-id --test-case case-id --model model-id --prompt-revision revision-id
```

For a normalized assessment use `--kind NORMALIZED --response path/to/normalized.txt --original-raw path/to/raw.txt --normalization-provenance 'operator and transformation'`. Use one assessment kind per packet; no normalization is inferred. Omit `--response` for a packet with no response. The E01 replay uses the current composer and requires its output to match the saved generation artifacts exactly; old prompts require the matching historical source revision. The CLI does not overwrite an existing packet.

Record each reviewer independently in a new file, chaining the latest record as input. Use a timestamp with timezone and cite actual evidence. PASS/FAIL require evidence references, while insufficient evidence can be PENDING_REVIEW with a reason. Reviewers may disagree. A reviewer ID is unique per check, maximum two IDs across the record.

```bash
./.venv/bin/python -B -m research.viper_e01.e05_workflow review \
  --packet path/to/new-packet --record path/to/current-record.json \
  --output path/to/reviewed-1.json --check evidence_traceability \
  --reviewer reviewer-1 --decision PENDING_REVIEW --reason 'Evidence needs review' \
  --evidence original_raw.txt --timestamp 2026-12-18T00:00:00Z
```

Do not treat this sample as a real assessment. Evidence references and reasons are recorded per reviewer; their truth must be checked by the researchers. Existing records and packet files are never overwritten. For a second reviewer use the first output as `--record` and a new `--output`.

External efficiency measurements can be recorded separately. Capture a real evidence file, measurement method and source; the workflow stores its absolute path and SHA-256 and validates its existence and hash. The tool does not establish that the source is truthful. Use `--kind input_tokens`, `output_tokens`, `processing_seconds` or `retry_count`; all except seconds are nonnegative integer counts. Prompt and response sizes are measured from actual packet files. Missing values remain unavailable.

```bash
./.venv/bin/python -B -m research.viper_e01.e05_workflow efficiency \
  --packet path/to/new-packet --record path/to/current-record.json \
  --output path/to/with-efficiency.json --kind input_tokens --value 123 \
  --method 'provider-reported usage' --provenance 'usage export' --evidence-file path/to/usage-evidence.json
```

The numerical value above is illustrative, not an estimate for any run. No monetary cost or human effort is added to new E05 records. Historical E01 fields are preserved and readable; they are excluded from E04 efficiency outputs.

Export per-run or multiple-run statistics to new files, repeating `--input` for each `packet-dir:record-path` and `--group-by` for dimensions. Inputs must all be SYNTHETIC or all RESEARCH, all RAW or all NORMALIZED, and use the same checklist version. E01 historical packets can be supplied with `--historical path/to/e01-packet --historical-kind RAW` (or NORMALIZED); this label must be established by the researcher. Historical E01 and E02 records must be summarized separately because their checklists differ. Historical cost fields are not reinterpreted as measured values. Hash verification checks the existing E01 bindings, not their authenticity.

```bash
./.venv/bin/python -B -m research.viper_e01.e05_workflow stats \
  --input path/to/packet:path/to/reviewed-record.json \
  --group-by module_profile --json path/to/new-stats.json --csv path/to/new-stats.csv
```

Grouping dimensions: experiment, module_profile, fix_strategy_id, fix_strategy_version, context_id, context_version, prompt_config_id, prompt_config_version, model, test_case, prompt_revision. Module identities and profile hash are read from the generation manifest; experiment, model, test case and revision are researcher-provided or UNKNOWN. CSV is a flattened JSON-value table; JSON retains the complete nested output.

## Statistics specification

Each rate contains numerator, denominator, samples (= denominator), and value; zero denominator gives null. Response rate = received / total; parsing = parsed / received; contract compliance = valid / received; validator pass = valid / validated. Per reviewer, checklist PASS rate = PASS / (PASS + FAIL), FAIL rate = FAIL / (PASS + FAIL); command quality PASS rate uses the same formula independently for each command criterion and reviewer. Counts of all six decision states accompany reviewer results. No conflict is collapsed into one decision.

Paired checks have two completed decisions (PASS, FAIL or NA). Agreement = matching paired / paired; coverage = paired / expected checks; reviewed checks have at least one completed decision; pending = expected minus paired; unreviewed have no review entries; differing = paired minus matching. A pending entry means a check is not unreviewed but remains pending until paired.

Efficiency output retains measured values, sample counts, sum as mean numerator, denominator, mean, and median for processing time. It includes prompt/response bytes, input/output tokens, processing seconds and retries. Missing measurements are excluded from means rather than treated as zero. No weighted quality score, monetary cost, human effort or cost coverage is produced.

## Evidence and limitations

`examples_e02_synthetic_v4/` contains synthetic-only records, per-run and grouped cross-run JSON/CSV; values and reviewers are invented. `test_e02.py`, `test_e03.py`, `test_e04.py`, `test_e05.py` cover rubric, static syntax/missing script, content review after parser failure, disagreement, missing measurements, profile grouping, historical E01 and origin/kind segregation. CLI import, review, efficiency and export were exercised with synthetic data.

Regression command: `env PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 GIT_OPTIONAL_LOCKS=0 BASH_ENV=/dev/null ENV=/dev/null ./.venv/bin/python -B -m pytest -q -p no:cacheprovider research/viper_e01 standalone_patch_assist/tests -k 'not test_collect_has_actionable_import_boundary_when_service_is_unavailable and not test_run_replays_real_b02_report_without_manual_bundle' --tb=short`. Result: 208 passed, 2 deselected, 194 subtests passed. The two collector execution tests were excluded; no collector or target interaction was needed. Accepted baseline evaluation bindings were verified after the changes.

The validator and shell syntax checks do not establish runtime correctness. The script literal checks and textual indicators are incomplete and may miss indirect effects. External provenance and manual decisions require human verification; no GUI, automatic reviewer adjudication, or model inference is included. Production research assessments remain pending until the researchers submit their own decisions.
