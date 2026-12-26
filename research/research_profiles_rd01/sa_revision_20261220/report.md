# SA research scope revision — RD-01, RD-03 and RD-04 proposal

This report supersedes the scope assumptions in `../first_report.md` about Self-Patch Whole Upgrade and incomplete Fig. 2 extraction. It is a research/design deliverable. No profile selector, new execution mechanism, production outcome contract, patch script or experiment has been run or implemented.

## Deliverables and source confidence

| Item | Artifact / result |
|---|---|
| Corrected definitions | [Self-Patch](../self_patch/definitions.json), [Fixing Outside the Box](../fixing_outside_the_box/definitions.json), [Ponta](../ponta/definitions.json), [Death Is Not the End](../death_is_not_the_end/definitions.json), [VIPER](../viper/definitions.json) |
| Complete Fig. 2 inventory and diagram | 44 leaves and original hierarchy in [definitions.json](../fixing_outside_the_box/definitions.json) and [diagram](fob_taxonomy.md); independently checked against [arXiv:2503.23357v1 p. 8 Fig. 2](https://arxiv.org/pdf/2503.23357#page=8), PDF SHA-256 `df3a8b1448261de9f5e75b3643f9ba7669bbc19bdd45fb29a874cdf5000e8b17` |
| Every-tactic capability assessment | [44-row matrix](fob_capability_matrix.tsv), including all requested fields and five allowed capability states |
| Shared interface and outcomes | [interface.md](interface.md) |
| VIPER baseline proposed rules | [viper_decision_table.md](viper_decision_table.md) |
| Self-Patch evidence/decision requirements | [self_patch_requirements.md](self_patch_requirements.md) |

The 44 Fig. 2 labels and hierarchy are `PAPER_DEFINED`; tactic IDs `FOB-01`–`FOB-44` are `VIPER_EXTENSION`. Fig. 2 and §4.1.2 mostly supply labels rather than per-leaf definitions or an automated selector. Accordingly, the matrix marks glosses `PAPER_DERIVED` or `UNRESOLVED` and every proposed evidence/decision/verification rule `VIPER_EXTENSION`. [Putty 0.81](https://arxiv.org/pdf/2503.23357#page=7) is the paper's concrete `upgrading vulnerable library to a secure version` example (§4.1.1 PDF p. 7). `NoSolu` remains a special non-actionable category with ten leaves and no required script.

### Research comparison and proposed A/B/C/D scope

| Profile | Original dimension and supported source | Proposed implementation scope |
|---|---|---|
| VIPER Default | Four patch-generation mechanisms from current [module config](../../../standalone_patch_assist/prompt_configs/patch_generation/default.json); caller selects strategy (`cli.py:34-35`, `composer.py:769-773`) | **A/B:** preserve three modules and four mechanisms. **C:** [four proposed rules](viper_decision_table.md) only after SA acceptance. **D:** none for baseline. Keep legacy prompt path. |
| Self-Patch | Targeted Patching is the framework; Whole Upgrade is paper comparator. APT/pip/source build are procedures, not author taxonomy ([ACSOS 2020](https://dance.csc.ncsu.edu/papers/ACSOS20.pdf) pp. 23–24 §§II-D, III-A.4) | **A:** retain both approaches and three procedures. **B:** OS-targeted to `PACKAGE_CHANGE` conditionally; Whole Upgrade gets distinct transaction scope; pip and source need new mechanisms. **C:** proposed verified ownership/candidate/environment gates. **D:** whole-upgrade command/impact validation, pip install, source build and post-state verification selected only after SA approves. |
| Fixing Outside the Box | Six major OSS tactic groups plus special `NoSolu`; 44 leaves from human card sorting, not a selector ([arXiv v1](https://arxiv.org/pdf/2503.23357#page=8) §§4.1.1–4.1.2 Fig. 2) | **A:** complete 44-name hierarchy; per-leaf semantic detail limited by source. **B:** [per-tactic matrix](fob_capability_matrix.tsv) includes existing and proposed mechanisms without dropping categories. **C/D:** SA chooses tactic subset and verification gates after reviewing matrix; source-patch/config/alternative-library/build/data workflows are separate capabilities. |
| Ponta et al. | Five §2.2 criteria determine vulnerable/fixed code in a library artifact; §3 CS/DE/RBS/OBS guide developer update choice, not execution selection ([ESE 25 (2020)](https://link.springer.com/content/pdf/10.1007/s10664-020-09830-x.pdf) pp. 3180–3192) | **A:** five code-status criteria and metrics preserved. **B:** verified manifest library update may use `DEPENDENCY_CHANGE`. **C:** implement code-status decisions only if fix-commit/AST/release-tree evidence exists; no paper-based patch selector. **D:** fix-commit AST and construct reachability evidence if SA wants method reproduction. |
| Death Is Not the End | Three image-lineage remediation events and two EOL events from [official poster](https://www.ieee-security.org/TC/SP2026/downloads/posters/sp2026posters-final102.pdf) p. 1 §2; full IEEE 18-page text unavailable | **A:** poster definitions only; full-paper details `UNRESOLVED`. **B:** explicit `FROM` migration can use `BASE_IMAGE_CHANGE` with original Dockerfile; implicit rebuild needs proposed same-`FROM` rebuild; overwrite maps only from independent fix evidence. **C/D:** lineage/build-context gates and rebuild verification proposed for SA; no paper selector. |

The observational frequencies in Death Is Not the End (poster p. 2 §3) are **not** strategy weights. Image mutation does not prove equivalence to rebuilding from the original Dockerfile. EOL does not prove `NO_APPLICABLE_REMEDIATION`, because an independently verified overwrite may exist. Full-paper retrieval checked IEEE DOI/stamp, IEEE S&P accepted-papers page, author/university pages and arXiv; only the official three-page poster was accessible. Full-paper pagination, further definitions and limitations remain `UNRESOLVED`.

## Evidence requirement matrix

| Profile/approach | Required evidence before decision | Missing or conflict response |
|---|---|---|
| Common | Validated immutable bundle; target/CVE/component binding; affected installed state; verified candidate provenance; exact evidence refs; caller constraints | `INSUFFICIENT_EVIDENCE`, `CONFLICTING_EVIDENCE` or `CONTROL_CONFLICT`; never fallback |
| VIPER four | Base predicates and added ownership/manifest/artifact/base-build gates are [per rule](viper_decision_table.md) | Current readiness is not selection; multiple supported routes remain `MULTIPLE_ALTERNATIVES` |
| Self-Patch Whole Upgrade | Manager ownership and corrected repo candidate; manager-wide transaction impact; environment and broad-change constraint | Mere apt/apk presence cannot establish applicability; no manager-owned fix means no Whole Upgrade decision |
| Self-Patch targeted OS / pip / source | Respectively OS package owner+repo; interpreter/venv+pip distribution owner+fixed artifact; immutable source+documented recipe+destination | Unsupported procedure gives `UNSUPPORTED_MECHANISM` after applicability is established; missing procedure evidence gives `INSUFFICIENT_EVIDENCE` |
| Fixing Outside the Box | Tactic-specific evidence for all 44 leaves in [matrix](fob_capability_matrix.tsv); security effect and functional impact where relevant | Label alone never selects a patch; four vague leaves marked `INSUFFICIENT_SOURCE` |
| Ponta | CVE-linked fix commit; vulnerable/fixed ASTs and artifact AST; release tree; dependency/resolution graph; construct-level call graph/traces for reachability; candidate metrics | `source.commit` alone is insufficient; network endpoint reachability is not vulnerable-code reachability |
| Death Is Not the End | Image lineage/tag/digests; CVE inheritance to base; EOL state; corrected upstream or downstream fix; original Dockerfile/build context and platform | Poster lacks selector. Missing lineage/build recipe or ambiguous alternatives cannot be converted to `BASE_IMAGE_CHANGE` |
| Outcome evaluation | Authorized attempt record; post-state artifact/component/CVE identity; mechanism-specific security check and functional check | `REMEDIATED`, `MITIGATED`, `UNSUCCESSFUL`, `UNVERIFIED` follow [interface definitions](interface.md); command completion or tactic name alone establishes none |

Ponta's five code-status rules are `AST equality` (pp. 3180–3181), `Intersection` (pp. 3182–3183 Definition 5), `Major release` (pp. 3183–3184 Definition 6), `Minor release` (p. 3184 Definition 7), `Greater release` (pp. 3184–3185). They require fix-commit and release/AST evidence; the paper says mixed fixed/vulnerable constructs need manual review (p. 3185 §2.2). `Minor release` yielded roughly 20% wrong results in its manually checked subset (p. 3205 Table 3), so that heuristic cannot prove a patch succeeded. CS/DE apply to direct calls; RBS/OBS can apply to transitive dependencies (p. 3192 §3). Current EvidenceBundle predicate enum has `source.commit` and `dependency.graph` but no AST/construct-call-graph predicate (`standalone_evidence_collector/contracts/v1/definitions.schema.json:383-392`). VIPER dynamic-probe reachability checks a network endpoint (`src/kalama/dynamic_probe_runtime.py:901-972`).

## Source-code impact and compatibility

| Source | Observed behavior | Required work after SA acceptance |
|---|---|---|
| `standalone_evidence_collector/service/collector.py:534,848`; `pipeline.py:70-108` | Collector owns acquisition; pipeline validates bundle | Profile functions consume validated snapshots; any AST/lineage/ownership predicate extension requires separate evidence contract review |
| `standalone_patch_assist/cli.py:34-35,96-107`; `composer.py:769-773` | Caller-selected strategy is required and authoritative | Add opt-in profile orchestration beside legacy entry; preserve exact frozen prompt and controls |
| `assembler/core.py:131-177,268-306,898-956`; `modules.py:15,32-100` | Readiness is evidence gate; three modules select definitions after mechanism known | Decision logic stays outside assembler/composer; keep `FIX_STRATEGY`, `CONTEXT`, `PROMPT_CONFIG` |
| `config/prompt_config.py:45-50,239-254`; `composer.py:843-850,1083,1114-1158` | Four mechanism IDs hardcoded in config/templates/prompt | New D mechanism requires config/template/readiness/prompt integration; no relabeling unsupported tactic into existing ID |
| `response_contracts.py:40-91,650-778` | Current command/response validator is mechanism-specific and OS-oriented for `PACKAGE_CHANGE`; no-script statuses exist | Extend parser/command rules for approved D; keep target/CVE/evidence/control/script safeguards; `NoSolu` decision sidecar needs no script |
| `research/viper_e01/patch_generation.py:22-45,79-120`; `e02_contract.py:14-70`; `e03_static.py:7-65`; `e04_stats.py:9-65`; `e05_workflow.py:43-116` | E01–E05 replay, human review, static checks, stats and workflow exist | Add decision-quality and outcome sidecars; preserve separation of automatic observations and human assessments; record timing/hash/profile IDs |
| `src/kalama/remediation/models.py:16-25`; `docker_backend.py:147-163` | Production `PatchStrategy` differs; executor supports only configured paths | No production bridge/outcome contract changes in this task; future mapping and human confirmation gate require separate approval |

Current definition data lists language-managed packages, while the active command recognizers for `PACKAGE_CHANGE` cover OS managers (`response_contracts.py:40-48,85-90,670-674`). This is a capability gap, not evidence of pip support. The existing offline snapshot `vulhub/tomcat:8.5.19` / `CVE-2021-2163` is `PARTIAL` with runtime freshness `UNKNOWN` (`research/experiments/EXP-01-20261218/test_cases/test_case_manifest.json:1-17`); it must not be treated as a positive decision fixture without added verified evidence.

## Proposed implementation and verification sequence

1. SA reviews `interface.md`, VIPER rule table and research scope. Freeze profile definition/mapping/rule versions and current baseline hashes. Use the already verified 288-file [source backup](../source_backup_20261220.sha256.json) and preserve historical run artifacts.
2. Implement only VIPER profile path with approved rules. Keep `generate --strategy` output byte-identical to frozen prompt SHA-256 `371a8cba744b5d494186c0d0276828aa7f14c8cda9d5adf2fe0bff61fc4a4806`. Test positive, negative, conflict and multiple-alternative cases; profile result must include rule IDs/reason/evidence references. Existing response validator regression must pass. Use one offline image snapshot first.
3. SA selects alternatives from complete Fig. 2 matrix and approves mechanism-specific verification before RD-05/RD-06. Implement each approved D incrementally, including evidence acquisition, prompt instruction, response/command validation, execution prerequisites and post-state verification. Keep `NoSolu` no-script.
4. Prepare matched cases on one environment/component and identical evidence/controls. Record definitions/mapping/rule and prompt hashes, decision time, composition time, prompt bytes and reliable token/response timing. Run E01–E05 offline checks and independent human review. Do not run inference, scripts, scans or exploit replay before their separate approvals.

## SA decisions still required

1. Accept the revised `DecisionResult` states including `CONTROL_CONFLICT`, `alternatives` and immutable decision manifest, and decide how research definitions/reasons enter the trusted prompt without changing the legacy prompt.
2. Approve or revise each `VIPER_EXTENSION` rule in the VIPER table, including any tie break and the stronger evidence gates.
3. Define allowed breadth and package-set impact review for Self-Patch Whole Upgrade; approve pip/source build verification procedures before D.
4. Select which of the 44 Fixing Outside the Box tactics to implement after reviewing every row. Confirm whether vague Fig. 2 labels need original GitHub issue examples before any selector is approved.
5. Decide whether Ponta's AST/code-status method will be implemented (new evidence capability) or profile remains candidate-review support; no automatic patch ranking is supplied by the paper.
6. Provide the Death Is Not the End full paper if full-paper claims are required; approve whether implicit same-`FROM` rebuild and lineage verification enter D.
7. Approve research outcome evidence criteria and any later production integration. Configuration and bypass tactics must be judged by post-state evidence, not by category name.

All proposed mappings/decision conditions here are `VIPER_EXTENSION` unless explicitly labeled `PAPER_DEFINED`. No research category is excluded because the current four mechanisms lack support.
