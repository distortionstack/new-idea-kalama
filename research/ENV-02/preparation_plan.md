# ENV-01 — Preparation plan

Status: DATASET_DESIGN_REVIEW_PENDING

No image acquisition, download, build, container start, scanner run, LLM inference, remediation or vulnerability reproduction is authorized by this document. No existing VIPER files, contracts, criteria or research definitions were changed.

## 1. SA review before preparation
Review the 30 cases, primary component scope, intended evidence gaps and proposed platform. Approve or replace proposed synthetic fixture identities. Confirm that each environment can be used under applicable rights and the researchers' controlled maintenance context. Confirm whether optional arm64 cases are feasible or should be replaced with equivalent amd64 observations (record change). Freeze catalog revision after approval.

## 2. Inventory and provenance (separate later task)
- Obtain read-only researcher workstation image inventory and relevant archived evidence identifiers. Do not infer image contents from names.
- Prefer existing local candidates only when they meet the sampling characteristic and provenance requirements. Compare actual component identity to the proposal and log any substitution. Reserve the original catalog and version the revised catalog.
- For public candidate repositories, propose exact approved tag, platform, immutable digest, publisher/source evidence and access constraints separately, before any acquisition. Do not use a mutable default tag as the experimental identity.
- For fixture designs, state intended package/runtime, dependency/artifact structure, source availability and the layout to be reviewed. Use benign synthetic component names and records; do not introduce deliberately exploitable software or real attack payloads.
- For historical ENV-01, retrieve archived data if authorized and available; use only environmental facts and provenance. Keep historical results and labels outside the model-facing evidence.

## 3. Evidence snapshot requirements (future preparation only)
For each case, freeze observed image identity/digest and architecture, scoped primary component/instance and related context, OS/runtime, installation ownership, available manager or dependency control, artifact placement, source/build context availability and relevant constraints. Record the source, collection date, evidence reference, hash, confidence/verification state, and reason for missing information. Record correction/candidate evidence only if independently established and approved for the research protocol. Never fabricate missing metadata.

The planned RICH/PARTIAL/SPARSE views are not evidence status assertions. Only after validation may a case be marked prepared; intentional omissions for ENV-16/29 and other partial designs must be documented. Maintain a separate complete preparation record where possible but provide identical restricted snapshots to every profile; do not expose evaluation labels, historical decisions or synthetic expected outputs. Apply the input allowlist in selection_rationale.md; never serialize the design catalog as model evidence.

## 4. Independent review and experiment gate
- Researchers independently assess fact sufficiency and applicability from frozen evidence; preserve disagreement and supporting reasons in the existing review workflow outside model input.
- Record profile/rule versions, evidence hash, controls hash and accepted profile outputs only during a later separately authorized offline evaluation. Keep unsupported, missing data, unresolved alternatives and not-run statuses distinct.
- 30 environments × 5 profiles = 150 potential matched evaluations, not a commitment to generate 150 prompts. Only compare proposal quality on eligible cases while reporting eligibility and unsupported/missing cases separately using the existing checklist/stat tooling.
- Begin with one approved historical or synthetic snapshot and confirm evidence integrity and identity binding. Do not start full experiment as part of ENV-01.

## 5. Acceptance of design
- All 30 rows and exact eight-stratum allocation documented.
- One primary component per case, related components separate; no expected strategy assigned.
- Verified official repository families separated from unverified future image content, and historical reports separated from synthetic plans.
- All five profiles receive the same planned evidence and controls, with explicit legitimate limits.
- No new mechanism, implementation or execution in this task.
- Actual preparation remains pending researcher approval.
