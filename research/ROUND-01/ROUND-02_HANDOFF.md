# ROUND-02 handoff

Status: PARTIALLY_COMPLETE_WITH_BLOCKERS. This directory is offline preparation, not a completed empirical experiment. Researcher control of inference and security testing remains required.

## Available artifacts

- All 30 identities and per-case preparation outcomes: `environment_manifest.json` / `.csv`.
- ENV-01: historical validated EvidenceBundle `research/experiments/EXP-01-20261218/test_cases/evidence_bundle.json`; its exact file SHA-256 and current-environment caveat are in the environment manifest. Five profile results are in `decisions/ENV-01-*.json` and the matrix. Current availability and freshness remain unknown; one SELECTED profile is a historical decision, not proof of an applicable fix or current runtime.
- ENV-29: `evidence/ENV-29/inventory.json`, a benign synthetic inventory containing deliberately incomplete identity, with no runtime or EvidenceBundle. It cannot yet be supplied to profile evaluation as an approved snapshot.
- Every planned case/profile position: `decision_matrix.json` / `.csv`; 5 assessed against ENV-01 historical data, 145 NOT_ATTEMPTED.
- Synthetic offline composition demonstrations: `prompts/viper/` and `prompts/self_patch/`; corresponding no-response E05 records and artifact bindings are in `evaluation_packets/`. These are integration fixtures, not ENV case outcomes or human evaluations.
- Tests, independent review limitations and hash inventory: `verification_report.md`, `artifact_manifest.json`; support gaps: `capability_gaps.md`.

## Remaining work

Prepare and verify controlled case environments and provenance, with explicit observed facts and preserved ambiguity; no current environment has been established. Construct and validate case-bound, profile-independent EvidenceBundles for ENV-02–ENV-30 where the facts support them, without inventing findings or candidate versions. Reassess historical ENV-01 freshness and component/target bindings. Evaluate profiles on each available validated snapshot; keep unavailability and unsupported mechanisms explicit. Prepare eligible review packets under the existing E01–E05 workflow. Independent human reviews are PENDING. The researchers decide any later inference or empirical testing under their own authorization.

## SA input continuation

`continuation_report.md` and `inventory_reconciliation.md` supersede the earlier statement that no local image metadata was verified: selected local image tags, IDs and platform metadata were observed read-only, but their package contents and lineage remain unknown. ENV-13–ENV-22, ENV-27–ENV-28 and ENV-30 have new partial metadata fixtures under `evidence/`; ENV-29 remains intentionally incomplete. They do not establish installed environments or validated case evidence. ENV-13 local acquisition and the failed collector-service attempt are documented in `evidence/ENV-13/`. All 29 nonhistorical cases still need case-bound evidence and the specific inputs in the environment manifest before their 145 profile positions can be assessed.

## Real-software recovery

Use the `recovery` field of `environment_manifest.json` for revised publisher references, case-specific missing evidence, and required researcher actions. ENV-18 adds a real locally observed Eclipse Compiler for Java JAR in a saved Tomcat image; `evidence/ENV-18/real_image_inventory.json` records the hash and the limits of this observation. No ENV-18 decision is eligible without a validated, properly bound EvidenceBundle. ENV-01 remains the only validated historical bundle and its five decisions are the only evaluated dataset positions. ENV-29 has no controlled projection because automatic review rejected that work; ENV-30 has no established two-route evidence. Existing 14 synthetic fixture records and two synthetic integration prompts are preserved and excluded from real-software and empirical results. Source validation-order repair was not applied following the same rejected delegated action. Prior versions of the principal ROUND-01 files are in `baseline-recovery/`; `recovery_baseline_sha256.json` records hashes before this continuation, not a baseline from before the original ROUND-01 work.
