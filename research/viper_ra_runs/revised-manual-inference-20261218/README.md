# Revised prompt — manual inference

SA accepted `response-markdown-instructions-v1`. This directory prepares one new run for each planned model: Gemini Hydrogen, Qwen 3.7 Plus and GPT-5.6. All runs are `NOT_RUN`; actual model identifiers, channel and settings remain `UNKNOWN` until recorded by the researcher. The original offline baseline and historical exploratory results remain separate.

For each model, start a new conversation and send the entire corresponding `generation/<run>/final_prompt.txt` unchanged. Record the actual model ID, channel, settings and any deviation before or with the run. Save the received raw Markdown as `response.md` without editing it; retain provider export bytes and record their SHA-256 when available. Capture input and output tokens, processing time, monetary cost, human effort and retry count with evidence, or mark each unavailable value `UNAVAILABLE` with its reason. Do not execute a proposed script.

Each `packets/<run>/` contains the existing checklist, an unrun E01 record, and `run_manifest.json` listing the revision and generation artifact hashes. `run_manifest.json` is separate from E01 `bindings.json`. The manifest labels the planned model; it does not establish which model actually ran. The full saved prompt SHA-256 for each run is `7a7996f1310086fc7fa0bcbc33d5abc06d695861cd736551be20371f2582114a`; the composer body SHA-256 is `4256b02c73414dde0e61ff3c6727d13cde2e2ce1631932049dd05aa997f58d3d`.

Return the raw response and recorded run details for the existing E01 parser and validator to create a new packet in a separate directory. Do not replace the unrun packet. Two researchers then independently assess the existing checklist and record their evidence and reasons. Human review is pending and no remediation success is asserted.
