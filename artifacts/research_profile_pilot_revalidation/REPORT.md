# Pilot Evidence Revalidation & Definition Adjudication

**Final status: `REVIEW_PENDING`**

Revalidation was read-only. Original bundles were not modified. No collector, Host Authority rule, Research Definition, Decision Rule, Composer, patch, exploit, or LLM API was changed or invoked.

## 1. Executive findings

1. CASE-01 is the only pilot case currently ready under Evidence Contract v2. Host Authority independently verified all three required relations.
2. CASE-02 and CASE-03 contain useful real evidence, but their bundles are Contract v1 and have no v2 verified relation set. They remain `IN_SCOPE_MISSING_EVIDENCE` until rebuilt/revalidated through existing v2 interfaces.
3. CASE-04 is **not a confirmed Base Image case**. It has a real Trivy finding and target digest, but no verified image lineage, chronology, Dockerfile/build context, or patched-base candidate. It is classified `CASE_CLASSIFICATION_UNVERIFIED`.
4. CASE-05 remains a valid negative control: the real Log4j snapshot lacks affected-instance binding and replacement provenance, so it remains fail-closed.
5. VIPER `dpkg` remains an unresolved definition decision, not a proven implementation defect. No rule change was made.

## 2. Source and artifact inventory

| Case | Bundle | SHA-256 | Contract | CLI validation |
|---|---|---|---|---|
| CASE-01 | `artifacts/fresh_replay_cve_2021_2163/collection/evidence_bundle.json` | `da667e132cb1c9f1b83ff0ddd1ad111c8f66ab46359ccfa01cf7f8b107075073` | v2.0.0 | exit 0, valid |
| CASE-02 | `standalone_patch_assist/artifacts/ec-fix-01/B03_DEPENDENCY_CHANGE/evidence_bundle.json` | `b7c7589b80c203f6cbabdf8ceccd9d650552745a6e391ac33ab9ed06cc786608` | v1.0.0 | exit 0, valid v1 only |
| CASE-03 | `standalone_patch_assist/artifacts/ec-fix-01/B02_ARTIFACT_REPLACEMENT/evidence_bundle.json` | `5097f2680733a5acc3eade8b5905d7658dd3b53bcee6204a2e492f05b9b60584` | v1.0.0 | exit 0, valid v1 only |
| CASE-04 | `standalone_patch_assist/artifacts/evaluation-ppg-fix-03/base_image_change__sufficient_evidence__B03_real__contract_blocked/evidence_bundle.json` | `1f9a1086d67a0f1abf2cf918e8665037b59bea222774c87e04c9d3df394b4aca` | v1.0.0 | exit 0, valid v1 only |
| CASE-05 | `standalone_patch_assist/artifacts/evaluation-ppg-fix-03/artifact_replacement__insufficient__B02_real/evidence_bundle.json` | `97aead3b2c7049295af881c1ed9f322ac682207c4741d927d2acc83cfc38180c` | v1.0.0 | exit 0, valid v1 only |

Additional content hashes:

- CASE-02 raw Trivy: `docs/lab/trivy_NtNJP/trivy-vulhub-struts2-2.3.30.json` — `5ca6c071f5fa52bee004ff85f9507cf15cb6f7ce491c8488d106eb5edccceda4`
- CASE-02 `pom.xml` — `283a4f720fe6cb2a77801ca8a60cfd5389430dd352ac05e354c3c74fbf9b80d5`
- CASE-02 installed JAR — `21161cc0b5056f34e0afca1feb42ebcc4bbcba0e2b075aa241c9be76b890fc65`
- CASE-03 candidate `log4j-core-2.16.0.jar` — `5d241620b10e3f1475320bc9552cf7bcfa27eeb9b1b6a891449e76db4b4a02a8`; this matches the recorded `artifact.digest`, but does not prove correction or compatibility.

## 3. Case revalidation

### CASE-01 — OS Package

Evidence is v2 with 29 observations and three relations. Host Authority replay accepted:

- `finding.affects`: `37ea903b-c8a5-4907-b832-dfef5a1e22ef`, evidence `2874fb28-4d86-41a8-a79b-ccc37bd347c2`
- `candidate.corrects`: `ca39e11a-0a0a-47ea-9dbc-efdfca1b85b4`, evidence `54554e8e-6220-4d9b-b873-ddb2fc1591e2`
- `candidate.compatible`: `150789d7-cd3f-4ff1-946f-b71a76447462`, evidence `afc2c044-3341-4283-aad6-3f63743e551d`

Normal CLI replay was isolated at `artifacts/research_profile_pilot_revalidation/case01_replay/`; all five commands exited 0:

| Profile | Raw decision | Research strategy | Execution strategy | Prompt readiness |
|---|---|---|---|---|
| VIPER | `CONTROL_CONFLICT` | — | — | not ready |
| Self-Patch | `SELECTED` | `TARGETED_OS_PACKAGE` | `PACKAGE_CHANGE` | `READY`; prompt generated |
| FOB | `SELECTED` | `FOB-31` | `PACKAGE_CHANGE` | `READY`; prompt generated |
| Ponta | `UNSUPPORTED_MECHANISM` | `UPDATE_SUITABILITY` | — | not ready; missing dependency-control evidence |
| Death Is Not the End | `INSUFFICIENT_EVIDENCE` | `IMPLICIT_UPDATE` | — | not ready; missing lineage |

Prompt file hashes:

- Self-Patch: `e3cc6dfa1d1c3bd3f47bd868e4848d7df1dba09bde4b48325e67cb8e8920297c`
- FOB: `dcfc32b50bfd6e67e3787d3f18e8b747ce09e8846b3c935b736ab15bf2b65dfe`

### CASE-02 — Dependency

The real Trivy report, POM, and installed Maven JAR exist and hash consistently with the preserved bundle. The bundle records `CVE-2017-5638`, `org.apache.struts:struts2-core@2.3.30`, and Trivy fixed versions `2.3.32, 2.5.10.1`.

- Affected component identity: `OBSERVED` in v1; not v2-authority verified.
- Installed version: `OBSERVED` (`2.3.30`).
- Candidate correction: `MISSING/UNVERIFIED`; fixed-version text is not candidate proof.
- Candidate compatibility: `MISSING/UNVERIFIED`.
- Provenance: source files exist, but no v2 relation/evidence chain exists.
- Classification: `IN_SCOPE_MISSING_EVIDENCE` for VIPER, FOB and Ponta; `IMPLEMENTATION_GAP` for Self-Patch; `OUT_OF_SCOPE` for Death.

### CASE-03 — Artifact Replacement

The real Log4j bundle records two installed locations:

- `opt/solr/server/lib/ext/log4j-core-2.14.1.jar`
- `opt/solr/contrib/prometheus-exporter/lib/log4j-core-2.14.1.jar`

The candidate JAR exists and its content hash matches the recorded digest. This verifies artifact content integrity only. It does not establish that the candidate corrects `CVE-2021-44228`, replaces both affected instances, or is compatible with the target.

- Finding/component binding: `UNVERIFIED` under v1; no v2 `finding.affects` relation.
- Candidate identity/content: artifact content hash `VERIFIED`; Candidate→Finding and Candidate→Instance relations `MISSING`.
- Compatibility: `MISSING/UNVERIFIED`.
- Classification: `IN_SCOPE_MISSING_EVIDENCE` for VIPER; `IMPLEMENTATION_GAP` for FOB; `OUT_OF_SCOPE` for Self-Patch, Ponta and Death.

### CASE-04 — Base Image

The preserved B03 report identifies a real Struts finding and target digest, but the bundle contains no verified `image.derived_from`, chronological lineage, Dockerfile/build context, or patched-base candidate. The original bundle source points to a missing `Download/.../trivy-vulhub-struts2-2.3.30.json` path; the same raw report is recoverable under `docs/lab/` with the matching SHA-256 above.

**Classification: `CASE_CLASSIFICATION_UNVERIFIED`.** A container finding is not sufficient to call the remediation a Base Image change. No Base Image prompt or positive result is claimed.

### CASE-05 — Negative Control

The preserved real B02 snapshot has the same Log4j CVE and installed version but lacks affected-instance location and replacement provenance. No v2 relation or independently verified candidate exists.

- Finding/component binding: `MISSING/UNVERIFIED`.
- Candidate identity/correction/compatibility: `MISSING`.
- Expected behavior: fail closed; no Prompt is a failure of the negative control.

## 4. Updated Case × Profile eligibility

| Case | VIPER | Self-Patch | FOB | Ponta | Death Is Not the End |
|---|---|---|---|---|---|
| CASE-01 | `UNRESOLVED` / `CONTROL_CONFLICT` | `IN_SCOPE_READY` / `SELECTED` | `IN_SCOPE_READY` / `SELECTED` | `OUT_OF_SCOPE` / `UNSUPPORTED_MECHANISM` | `OUT_OF_SCOPE` / `INSUFFICIENT_EVIDENCE` |
| CASE-02 | `IN_SCOPE_MISSING_EVIDENCE` / not replayed v2 | `IMPLEMENTATION_GAP` / not replayed v2 | `IN_SCOPE_MISSING_EVIDENCE` / not replayed v2 | `IN_SCOPE_MISSING_EVIDENCE` / not replayed v2 | `OUT_OF_SCOPE` / not replayed v2 |
| CASE-03 | `IN_SCOPE_MISSING_EVIDENCE` / not replayed v2 | `OUT_OF_SCOPE` / not replayed v2 | `IMPLEMENTATION_GAP` / not replayed v2 | `OUT_OF_SCOPE` / not replayed v2 | `OUT_OF_SCOPE` / not replayed v2 |
| CASE-04 | `IN_SCOPE_MISSING_EVIDENCE` / not replayed v2 | `OUT_OF_SCOPE` / not replayed v2 | `IMPLEMENTATION_GAP` / not replayed v2 | `OUT_OF_SCOPE` / not replayed v2 | `UNRESOLVED` / not replayed v2 |
| CASE-05 | `IN_SCOPE_MISSING_EVIDENCE` / not replayed v2 | `OUT_OF_SCOPE` / not replayed v2 | `IMPLEMENTATION_GAP` / not replayed v2 | `OUT_OF_SCOPE` / not replayed v2 | `OUT_OF_SCOPE` / not replayed v2 |

Definition coverage, implementation coverage, evidence readiness, prompt readiness, and remediation readiness remain separate dimensions. No remediation success is inferred from a generated Prompt.

## 5. VIPER `dpkg` definition decision record

**Existing definition evidence:** `PACKAGE_CHANGE` is defined as changing installed software through a package manager that owns/manages the affected package (`standalone_patch_assist/prompt_configs/patch_generation/default.json:397-404`); the current profile mapping is identity-only (`research_profiles/viper/mapping.json:4-10`). The profile definition file is `DRAFT_SA_REVIEW` (`research_profiles/viper/definitions.json:2`).

**Current implementation:** `dpkg` is detected in the Fresh bundle, but rejected by `_OS_MANAGERS` (`research_profiles/viper/decision.py:21`, `:176-182`).

**Candidate interpretations:**

1. Package-database ownership only: `dpkg` qualifies for package identity, but not necessarily repository upgrade.
2. System package installation: `apt` and `dpkg` are distinct execution mechanisms; the presence of `dpkg` does not prove `apt` or repository metadata.
3. Repository-managed upgrade: only an `apt`/repository evidence chain qualifies; `dpkg` alone remains insufficient.
4. Combined system package class: both qualify, but require separate availability/transaction evidence.

**Recommended interpretation for human approval:** treat `dpkg` as package-database/ownership evidence, not proof of `apt` availability or repository-based remediation. Keep VIPER selection unresolved until the research owner chooses whether `PACKAGE_CHANGE` is defined by ownership, execution, or both.

**Required approval:** research owner/SA must approve the interpretation before any rule change. No automatic approval is made here.

## 6. Regression results

Executed:

```text
./.venv/bin/python -m standalone_patch_assist.cli validate --bundle <each CASE bundle>
```

All five commands exited `0`; CASE-01 is valid v2, CASE-02–05 are valid only under their existing v1 contracts.

Executed:

```text
./.venv/bin/python -m pytest -q standalone_patch_assist/tests standalone_evidence_collector/tests
```

Exit code `0`: **518 passed, 4 skipped, 161 subtests passed**.

The CASE-01 Host Authority resolver check exited `0` and accepted exactly one relation for each required predicate. The normal CLI replay exited `0` for all five profiles; readiness and decision state, not exit code, were used for conclusions.

## 7. Remaining blockers and next actions

- Rebuild/revalidate CASE-02 and CASE-03 through existing v2 interfaces; do not promote fixed-version or artifact-digest observations into correction/compatibility relations.
- Repair CASE-04 provenance only through existing source artifacts, then acquire verified image lineage and Dockerfile/build context. Until then it remains `CASE_CLASSIFICATION_UNVERIFIED`.
- Preserve CASE-05 as the negative control and fail closed.
- Obtain human adjudication of the VIPER `dpkg` interpretation.
- Do not invoke LLM evaluation or expand to 30 cases until at least the intended positive cases are v2 evidence-ready.
