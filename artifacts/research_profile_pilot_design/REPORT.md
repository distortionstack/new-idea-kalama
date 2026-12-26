# Research Profile Pilot Experiment Design

**Final status: `REVIEW_PENDING`**

This is a design artifact only. No source code, Decision Rule, Composer, Validator, collector, or runtime behavior was modified; no patch, exploit, or external LLM API was executed. Read-only profile replay was used only to preserve observed statuses.

## A. VIPER `dpkg` consistency finding

Current behavior is reproducible: the Fresh `CVE-2021-2163` bundle records `package.manager=dpkg`, while VIPER's `_OS_MANAGERS` contains `apt`, `apt-get`, `apk`, `dnf`, `yum`, and `rpm`, but not `dpkg` (`research_profiles/viper/decision.py:21`). The package route becomes unsupported at `:176-182`; requesting `PACKAGE_CHANGE` then returns `CONTROL_CONFLICT` at `:249-254`.

The current profile definition file itself is marked `DRAFT_SA_REVIEW` (`research_profiles/viper/definitions.json:2`) and does not explicitly state that `dpkg` is excluded: `research_profiles/viper/definitions.json:15-24` lists the four mechanisms without manager enumeration, and `research_profiles/viper/mapping.json:4-10` maps `PACKAGE_CHANGE` to itself. The only explicit `APT/dpkg` wording is in prompt definition/reference material; `standalone_patch_assist/prompt_configs/viper_definitions_reference.json:1-5` is marked `DRAFT_PENDING_HUMAN_APPROVAL`, while `patch_generation/default.json:554-567` calls these examples and says they do not establish tool presence.

**Classification: `UNRESOLVED` definition ambiguity, not a confirmed implementation defect.** The evidence proves that the implementation rejects `dpkg`; it does not prove that the approved definition requires accepting it. `dpkg` and `apt` must remain separate installation semantics until the research owner decides whether `PACKAGE_CHANGE` covers package-database ownership, repository transactions, or both. No rule change is proposed in this task.

## B. Five pilot cases

| Case | Mechanism | Real evidence already present | Installed / candidate information | Missing or limiting evidence | Primary verification |
|---|---|---|---|---|---|
| CASE-01 | OS Package | `artifacts/fresh_replay_cve_2021_2163/collection/evidence_bundle.json`; Fresh v2; Trivy + Debian Snapshot + Debian Security Tracker | `openjdk-8-jre-headless` `8u141-b15-1~deb9u1` → `8u292-b10-0+deb9u1`; `CVE-2021-2163`; `vulhub/tomcat:8.5.19` | VIPER `dpkg` policy ambiguity; otherwise three verified Relations exist | Host Authority; `finding.affects`, `candidate.corrects`, `candidate.compatible`; package availability and architecture |
| CASE-02 | Dependency | `standalone_patch_assist/artifacts/ec-fix-01/B03_DEPENDENCY_CHANGE/evidence_bundle.json`; raw Trivy `docs/lab/trivy_NtNJP/trivy-vulhub-struts2-2.3.30.json`; local `pom.xml`/Maven artifact sources | `org.apache.struts:struts2-core` `2.3.30` → Trivy fixed versions `2.3.32` / `2.5.10.1`; `CVE-2017-5638`; `vulhub/struts2:2.3.30` | Bundle is v1 and has no v2 verified candidate correction/compatibility; fixed version is not candidate proof | Maven manifest/resolved graph, candidate repository provenance, compatibility, correction advisory |
| CASE-03 | Artifact Replacement | `standalone_patch_assist/artifacts/ec-fix-01/B02_ARTIFACT_REPLACEMENT/evidence_bundle.json`; preserved Trivy and candidate JAR | `log4j-core` `2.14.1` → candidate artifact `2.16.0`; `CVE-2021-44228`; `vulhub/solr:8.11.0`; candidate digest is recorded | Two installed locations; v1 evidence and no v2 authority relation binding candidate to each affected instance | Exact instance binding, artifact URL/checksum/provenance, replacement compatibility |
| CASE-04 | Base Image | `standalone_patch_assist/artifacts/evaluation-ppg-fix-03/base_image_change__sufficient_evidence__B03_real__contract_blocked/evidence_bundle.json`; preserved raw Trivy B03 | `vulhub/struts2:2.3.30`; `CVE-2017-5638`; target digest and fixed version observed | No verified `image.derived_from`/chronology, Dockerfile/build context, or patched base candidate; evaluation marks those optional inputs missing | Verified lineage, FROM change, target rebuild context, candidate compatibility |
| CASE-05 | Ambiguous / insufficient evidence control | `standalone_patch_assist/artifacts/evaluation-ppg-fix-03/artifact_replacement__insufficient__B02_real/evidence_bundle.json`; preserved real B02 Trivy snapshot | `log4j-core` `2.14.1`, `CVE-2021-44228`, `vulhub/solr:8.11.0`; affected location and replacement provenance absent | Deliberately preserves the real missing-location/ambiguous-instance condition; not a synthetic positive | Resolver must fail closed with missing binding; no Prompt is a success criterion |

CASE-03 and CASE-05 share the same real Log4j family but are different evidence conditions. They must not be counted as independent CVEs; CASE-05 is a negative control.

## C. Case × Profile eligibility

Classifications use the task definitions, active mappings, and available evidence. `raw` is the latest observed decision where a v2 replay exists; otherwise it is explicitly marked `NOT_REPLAYED_V2` rather than inferred from an old v1 result.

| Case | VIPER | Self-Patch | FOB | Ponta | Death Is Not the End |
|---|---|---|---|---|---|
| CASE-01 OS package | `UNRESOLVED` / raw `CONTROL_CONFLICT` | `IN_SCOPE_READY` / raw `SELECTED` | `IN_SCOPE_READY` / raw `SELECTED` | `OUT_OF_SCOPE` / raw `UNSUPPORTED_MECHANISM` | `OUT_OF_SCOPE` / raw `INSUFFICIENT_EVIDENCE` |
| CASE-02 Dependency | `IN_SCOPE_MISSING_EVIDENCE` / `NOT_REPLAYED_V2` | `IMPLEMENTATION_GAP` / `NOT_REPLAYED_V2` | `IN_SCOPE_MISSING_EVIDENCE` / `NOT_REPLAYED_V2` | `IN_SCOPE_MISSING_EVIDENCE` / `NOT_REPLAYED_V2` | `OUT_OF_SCOPE` / `NOT_REPLAYED_V2` |
| CASE-03 Artifact | `IN_SCOPE_MISSING_EVIDENCE` / `NOT_REPLAYED_V2` | `OUT_OF_SCOPE` / `NOT_REPLAYED_V2` | `IMPLEMENTATION_GAP` / `NOT_REPLAYED_V2` | `OUT_OF_SCOPE` / `NOT_REPLAYED_V2` | `OUT_OF_SCOPE` / `NOT_REPLAYED_V2` |
| CASE-04 Base Image | `IN_SCOPE_MISSING_EVIDENCE` / `NOT_REPLAYED_V2` | `OUT_OF_SCOPE` / `NOT_REPLAYED_V2` | `IMPLEMENTATION_GAP` / `NOT_REPLAYED_V2` | `OUT_OF_SCOPE` / `NOT_REPLAYED_V2` | `IN_SCOPE_MISSING_EVIDENCE` / `NOT_REPLAYED_V2` |
| CASE-05 Negative control | `IN_SCOPE_MISSING_EVIDENCE` / `NOT_REPLAYED_V2` | `OUT_OF_SCOPE` / `NOT_REPLAYED_V2` | `IMPLEMENTATION_GAP` / `NOT_REPLAYED_V2` | `OUT_OF_SCOPE` / `NOT_REPLAYED_V2` | `OUT_OF_SCOPE` / `NOT_REPLAYED_V2` |

Basis: VIPER has four active mechanism mappings (`research_profiles/viper/mapping.json:4-10`); Self-Patch only maps `TARGETED_OS_PACKAGE` to `PACKAGE_CHANGE` (`research_profiles/self_patch/mapping.json:4-10`); FOB's active executable subset is `FOB-01..04` and `FOB-31` (`research_profiles/fixing_outside_the_box/mapping.json:4-50`); Ponta only maps unique dependency suitability to `DEPENDENCY_CHANGE` (`research_profiles/ponta/mapping.json:4-16`); Death only actively maps `EXPLICIT_UPDATE` to `BASE_IMAGE_CHANGE` (`research_profiles/death_is_not_the_end/mapping.json:4-47`).

## D. Controlled conditions

1. Freeze each EvidenceBundle and all referenced raw reports/artifacts by SHA-256 before eligibility assessment.
2. Use the same bundle snapshot, Composer version, modules, safety constraints, and objective for every eligible profile/case comparison.
3. Keep profile-specific taxonomy, decision controls, and context requirements unchanged; record them in the existing `decision_manifest.json`.
4. Keep `research_strategy` and `execution_strategy` separate. A common execution mechanism does not make research strategies equivalent.
5. Generate prompts only for `SELECTED` and `READY`. Record prompt identity and manifest hashes; do not equate prompt generation with remediation success.
6. LLM execution is a later phase. Use one pinned model/version/configuration for all comparable prompts; do not expose reference classifications.

## E. Quality metrics

- **Definition coverage:** `in-scope cases / total cases`; report separately for active mapping, sufficient evidence, and valid Prompt/patch proposal.
- **Classification correctness:** exact match to a pre-registered reference mechanism/profile classification, evaluated only for eligible cases. `OUT_OF_SCOPE` is not a failure.
- **Remediation correctness:** independent binary checks for identity binding, fixed candidate, mechanism consistency, evidence references, compatibility, and safety constraints.
- **Patch success:** only in a later authorized phase: rebuild, deployment, rescan, functional checks, and (if separately approved) exploit regression. Not measured in this task.
- **Consistency:** repeated trials compare decision status, mechanism, required/missing evidence, cited references, and canonical Prompt identity; wording/length need not match.

## F. Cost metrics

- Input/output tokens: provider-reported usage when available; otherwise tokenizer estimate with tokenizer name/version recorded as `ESTIMATE`, never as measured usage.
- Response time: wall-clock from request submission to structured response; report network/service wait separately from model time.
- Context preparation: operator minutes and number of evidence fields/bytes prepared.
- Human intervention: count and time of manual corrections, adjudications, or evidence additions.
- Do not combine quality and cost into a weighted score.

## G. Repeatable protocol

```text
CASE FREEZE + HASH
        ↓
APPLICABILITY (Case × Profile + raw decision status)
        ↓
PROMPT GENERATION (existing CLI/Composer; only SELECTED + READY)
        ↓
LLM RESPONSE (later, same pinned model/config)
        ↓
RESPONSE VALIDATION
        ↓
INDEPENDENT REMEDIATION VERIFICATION
        ↓
QUALITY + COST JSON OBSERVATIONS
```

Each run records: case ID, profile/version, bundle hash, raw decision, experimental eligibility, controls, composition manifest hash, prompt hash, model/config (if used), token source/estimate flag, wall time, validation result, human intervention, and independent verification result.

## H. Gaps and recommendation

- No real v2, authority-verified Dependency, Artifact Replacement, or Base Image case is currently ready for a clean positive comparison. CASE-02–05 are valid pilot candidates but require evidence revalidation/acquisition before they can be `IN_SCOPE_READY`.
- The `dpkg` question must be adjudicated by the research owner before using CASE-01 as a VIPER positive; do not silently add `dpkg` to the rule.
- Existing RD05 profile fixtures are synthetic/offline and are useful for rule regression only, not as pilot evidence (`research/research_profiles_rd01/sa_revision_20261220/rd05_implementation_offline/README.md`).

**Recommendation:** approve the design for review, freeze CASE-01 and the four preserved real evidence conditions, then perform a separate evidence-revalidation pass. Do not expand to 30 cases or invoke LLM evaluation until the missing v2 evidence and the VIPER `dpkg` scope decision are resolved.
