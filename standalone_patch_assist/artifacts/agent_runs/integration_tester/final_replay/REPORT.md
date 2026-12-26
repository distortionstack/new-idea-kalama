# Fresh Replay Report — final_replay

## Commands / exit codes
- Observed command (validation metadata): `validate` (final_replay/validation.json, field `command`).
- Exit code: not recorded in the fresh artifacts (UNKNOWN).

## Bundle validation
- validation.json: bundle_id `f950052a-c6ce-444f-9f26-d876d8c0b92b`; collection_status `PARTIAL`; contract_version `1.0.0`; valid `true`; issue_count `0`; issues `[]`.
- `validate_bundle` cross-record validators (0 issues): bundle digest; source/acquisition/snapshot/content linkage; observation provenance; fact registry; task/attempt history; partial-result publication; timeout/superseded rejection; typed prerequisites; request scheduler budget alignment; candidate↔resource identity; provider result linkage; deterministic key integrity.

## Collection counts (collection/evidence_bundle.json)
| Item | Count |
|---|---|
| acquisitions | 2 (1 read from dpkg status file; 1 manual trivy report; both succeeded) |
| attempts | 4 (3 COLLECTED, 1 PARTIAL) |
| tasks | 4 (3 COLLECTED, 1 PARTIAL) |
| contents | 2 (dpkg status, 145487 bytes; trivy report JSON, 3013594 bytes) |
| evidence_references | 2 |
| snapshots | 2 |
| sources | 2 (package-acquisition file_path; trivy-import provider_record `caller-supplied:trivy-report`) |
| warnings | 8 (7 UNKNOWN_VALUE, 1 PARTIAL_RESULT) |
| errors | 0 |
| relations | 0 |
| facts | 0 |
| identity candidates | 2 |
| identity resources | 2 |
| identity subjects | 2 |
| observations (top-level) | 23 (46 `observation_id` occurrences total; 23 mirrored in provider outputs) |
| provider_results | 4 (package-context PARTIAL; trivy-import, trivy-image-binding, component-identity COLLECTED) |

## Relation predicates and Authority
- relations: 0 (fact_registry.relations is empty); relation predicates: none instantiated.
- predicate registry: 49 initial-slice predicates declared (urn:kalama:standalone-evidence-collector:predicates:initial-slice, version 1.0.0).
- Authority: `package-acquisition` (local_file), `trivy-import` (provider_record); trust `unknown` for both.

## Identity / provenance / digest / contract checks
- bundle_id `f950052a-c6ce-444f-9f26-d876d8c0b92b`; contract_version `1.0.0` (bundle, request, validation agree).
- bundle_digest: sha256 `9917e8a557d479bbe151ef1a1aef9b29597c552398ab8b11fe0e9b6d20252743`; canonical spec `KALAMA-CANONICAL-JSON-V1`; /bundle_digest excluded.
- contents: dpkg status sha256 `7626b17613d14d4c2dc26aceea837c3739478b2ebf9432083bf7398c68a4324e`; trivy report JSON sha256 `ae81bd4282b7bb7d93fe4d1c5c62b38b0cdadf337ac749cf2a6b90ec6c18dac1`.
- identity keys present for 2 candidates, 2 resources, 2 subjects (candidate_key/resource_key/identity_key with canonical_form + digest); candidate→resource binding via candidate_id; observation subject_ref/subject_proposal bindings.
- provenance chains: acquisition→source; snapshot→acquisition/content; evidence_reference→acquisition/content/snapshot/source; observation provenance → acquisition_event_id, content_identity_id, snapshot_identity_id, source_identity_id; observations carry evidence_references.
- No contract violations (0 validation issues).

## D3 alias status
- NOT APPLIED. Candidate records (identities.candidates) carry `ecosystem: "deb"` (2/2) (evidence_bundle.json:708, :727), while the bound component subject and observation subject attributes carry `ecosystem: "debian"`. Current source D3 rule (component_identity adapter alias map deb/dpkg→debian; test at standalone_evidence_collector/tests/providers/adapters/component_identity/test_component_identity.py:72) is not reflected in the candidate records.

## Profile decisions (5; all share controls: component_origin OS_PACKAGE, fix_selection_policy MINIMUM_FIXED, fix_source PACKAGE_REPOSITORY, fix_strategy PACKAGE_CHANGE)
| Profile | Status | Applied rules | Missing requirements | Research strategy | Reason |
|---|---|---|---|---|---|
| viper | CONTROL_CONFLICT | none | PACKAGE_CHANGE | null | Caller strategy is not supported by current applicability evidence. |
| death_is_not_the_end | CONTROL_CONFLICT | DINE-MODE-01 | PACKAGE_CHANGE | null | Caller-selected Death mode is not recognized. |
| self_patch | CONTROL_CONFLICT | SELF-WHOLE-01, SELF-OS-01, SELF-PIP-01, SELF-SOURCE-01 | PACKAGE_CHANGE | null | Caller-selected Self-Patch strategy is not recognized. |
| fixing_outside_the_box | INSUFFICIENT_EVIDENCE | PACKAGE_CHANGE | evidence required for PACKAGE_CHANGE | PACKAGE_CHANGE | PACKAGE_CHANGE was requested but required evidence is missing or not applicable. |
| ponta | INSUFFICIENT_EVIDENCE | PONTA-CANDIDATE-01 | verified candidate correction and compatibility | UPDATE_SUITABILITY | Candidate correction and compatibility are not established for the affected dependency context. |

## Readiness / Final Prompt count
- generation_readiness: null for all five profiles.
- final_prompt_file_sha256: null; prompt_sha256: null; prompt_composition: NOT_APPLICABLE (present in 4 of 5 manifests; viper has no prompt_composition field).
- Final Prompt count: 0.

## Genuine fresh result vs missing integration
- Genuine fresh collection: yes (2 acquisitions, 4 attempts, 4 tasks, 2 contents, 2 candidates, 2 resources, 2 subjects, 23 top-level observations, 4 provider results).
- Partial: collection_status PARTIAL; relations 0; facts 0.

## Completion criteria
- FAIL.
Blocking defects reproducible in this fresh replay:
1. collection_status PARTIAL; package-context task PARTIAL (missing repository).
2. Missing package context/repository evidence (warnings: "package context is missing repository", "acquisition: package.available_version: candidate metadata source unavailable", "advisory-lookup/dependency-graph/candidate-availability/maven-registry-metadata/artifact-inspection: evidence: no provider-compatible acquisition records are available", "no allowlisted candidate metadata source was configured").
3. No relation records and no facts.
4. D3 alias normalization not applied (candidate ecosystem "deb" vs subject "debian").
5. No generation readiness and no Final Prompt for any profile (all five decisions are CONTROL_CONFLICT or INSUFFICIENT_EVIDENCE).
