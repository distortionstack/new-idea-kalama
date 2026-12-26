# ENV-02 — Compatibility assessment

Scope: read-only review of ENV-01 design artifacts against documented RD-04/RD-05 capability evidence. No research definition, decision code, run artifact or expected outcome was changed.

## Findings

- Class normalization applied here: `SUPPORTED_CONDITIONAL → SUPPORTED`, `PARTIAL → PARTIALLY_SUPPORTED`. `SUPPORTED` means a mechanism family is recognized, not a verified runnable or patchable case.
- All 30 cases are design-only (`runtime_verified: false`), with no pinned digest/tag, verified installed version or generated decision; compatibility is therefore planning-level (`environment_catalog.json:8,120-124,2327`; `compatibility_report.md:5,69`).
- Definition coverage is broader than implementation coverage. Every case declares topic coverage for all five frameworks, but current VIPER recognizes only four mechanism families: OS package change, dependency change, artifact replacement and explicit base-image change (`viper_decision_table.md:13-16`). RD-05 added deterministic applicability selectors, not new collectors, executors or response contracts (`rd05_implementation.md:9-14`; `rd06_capability_gaps.md:3-11`; `interface.md:11,43-47`).
- Applicability, mechanism support and generation readiness are separate gates. A manager name, manifest filename, artifact path or image tag is insufficient route evidence; readiness can remain `INFORMATION_REQUIRED` after applicability (`viper_decision_table.md:7-9,13-20`; `interface.md:32-39`).
- Documented implementation gaps affecting this dataset: Pacman, direct language/environment-manager installation (pip, npm, gem, Composer, Conda, Mamba), source build/patch, embedded/fused artifact replacement, broad transaction impact and tie-breaks, implicit/overwrite base modes, build-context equivalence, and Ponta AST/reachability/ranking (`compatibility_report.md:56-64`; `rd05_implementation.md:33-38`; `rd06_capability_gaps.md:13-20`).
- Counts: SUPPORTED 5 (ENV-02, 03, 04, 13, 18); PARTIALLY_SUPPORTED 14; UNSUPPORTED 10; UNKNOWN 1. This matches the source planning distribution (`compatibility_report.md:14-19`), with labels normalized.

## Evidence references

- `research/ENV-01/environment_catalog.json:42-53` — support semantics and evidence levels; `:56-2325` — 30 case records; `:2327` — model-input boundary.
- `research/ENV-01/compatibility_report.md:23-54` — per-case planning status; `:56-70` — framework limits and interpretation.
- `research/research_profiles_rd01/sa_revision_20261220/viper_decision_table.md:7-9` — three separate assessments; `:13-16` — mechanism predicates; `:18-22` — lineage/ownership inference ban and alternatives.
- `research/research_profiles_rd01/sa_revision_20261220/rd05_implementation.md:16-23` — supported selector rules; `:25-39` — offline verification scope and remaining work.
- `research/research_profiles_rd01/sa_revision_20261220/rd05_implementation_offline/rd06_capability_gaps.md:5-20` — supported-now versus deferred capability.
- `research/research_profiles_rd01/sa_revision_20261220/interface.md:28-41` — decision states; `:43-47` — compatibility boundaries.
- No revision-root `rd06_capability_gaps.md` was present; the inspected file is the `rd05_implementation_offline/` copy. Shorthand below: `cat` = environment_catalog.json, `rep` = compatibility_report.md, `vdt` = viper_decision_table.md, `gaps` = rd05_implementation_offline/rd06_capability_gaps.md.

## Per-case classification table (all 30)

| Case | Class | Definition coverage (declared focus) | Implementation capability / missing evidence or unsupported mechanism |
|---|---|---|---|
| ENV-01 | PARTIALLY_SUPPORTED | owner vs frontend; targeted scope; candidate evidence; lineage | dpkg-only reported as unsupported frontend; digest, release, version and frontend evidence absent. `cat:56-130; rep:25` |
| ENV-02 | SUPPORTED | Debian-eco owner vs frontend | APT in inspected manager set; conditional on real ownership, manager identity and version; no tag/digest. `cat:132-207; rep:26` |
| ENV-03 | SUPPORTED | manager-specific data ownership | APK in inspected manager set; libc, manager availability, package presence and tag/digest unverified. `cat:209-284; rep:27` |
| ENV-04 | SUPPORTED | RPM database vs frontend | DNF/RPM in inspected manager set; actual frontend variant and installed version unverified. `cat:286-361; rep:28` |
| ENV-05 | PARTIALLY_SUPPORTED | owner/frontend plus restricted access | RPM family does not establish a minimal frontend; fixture unbuilt, frontend and repository access unknown. `cat:363-436; rep:29` |
| ENV-06 | UNSUPPORTED | definitions beyond recognized managers | Pacman absent from inspected OS manager allowlist; no verified extension. `cat:438-513; rep:30` |
| ENV-07 | UNSUPPORTED | language ownership vs OS | No verified v4 route for direct pip installation; Self-Patch pip execution deferred; base/version unknown. `cat:515-590; rep:31; gaps:15` |
| ENV-08 | UNSUPPORTED | runtime install vs declaration | Direct npm-manager update not established; project-manifest route is a separate case. `cat:592-667; rep:32` |
| ENV-09 | UNSUPPORTED | gem ownership and runtime | Direct gem installation not validated by the OS-oriented contract; native-extension evidence missing. `cat:669-744; rep:33` |
| ENV-10 | UNSUPPORTED | vendor install vs declaration | No verified direct Composer operation; `composer.json` absent from inspected manifest allowlist. `cat:746-821; rep:34; vdt:14` |
| ENV-11 | UNSUPPORTED | environment ownership and solver | No verified Conda mechanism or validator; fixture unbuilt, channel/build metadata absent. `cat:823-896; rep:35` |
| ENV-12 | UNSUPPORTED | Mamba frontend and platform | No verified Mamba command/response route; frontend equivalence not assumed; arm64 variant unverified. `cat:898-971; rep:36` |
| ENV-13 | SUPPORTED | controlling declaration, graph, resolved identity | Maven manifest recognized; requires fixed version, purl and source path; fixture unbuilt. `cat:973-1046; rep:37; vdt:14` |
| ENV-14 | PARTIALLY_SUPPORTED | property-controlled declaration | Maven route recognized; effective property owner and generation specifics not demonstrated. `cat:1048-1121; rep:38` |
| ENV-15 | PARTIALLY_SUPPORTED | central ownership, multiple consumers | Manifest route exists; central edit and multi-consumer impact unproven. `cat:1123-1196; rep:39` |
| ENV-16 | PARTIALLY_SUPPORTED | graph-only applicability vs readiness | Graph may establish the route, but assembler requires `source.path`; withheld manifest blocks composition. `cat:1198-1271; rep:40; vdt:14` |
| ENV-17 | PARTIALLY_SUPPORTED | lockfile authority vs declared range | npm identifiers recognized; lock consistency and regeneration support unverified. `cat:1273-1346; rep:41` |
| ENV-18 | SUPPORTED | discrete artifact identity and placement | Artifact route recognized; needs independent placement, trusted identity and fixed version; replacement integrity unverified. `cat:1348-1421; rep:42; vdt:15` |
| ENV-19 | PARTIALLY_SUPPORTED | whole-app identity vs internals | Artifact route exists; whole-package identity and equivalent replacement unverified. `cat:1423-1496; rep:43` |
| ENV-20 | PARTIALLY_SUPPORTED | nested artifact vs host unit | Top-level artifact support does not establish embedded replacement; build recipe and host replacement evidence missing. `cat:1498-1571; rep:44` |
| ENV-21 | PARTIALLY_SUPPORTED | distribution-level artifact | Artifact route conditional on identity/placement; no general rebuild capability; arm64/platform unverified. `cat:1573-1646; rep:45` |
| ENV-22 | UNSUPPORTED | attribution without separate file | Fused code is not independently replaceable; source/schema patch contracts deferred. `cat:1648-1721; rep:46; gaps:16` |
| ENV-23 | PARTIALLY_SUPPORTED | base lineage; implicit/explicit/overwrite | Explicit base route conditional; needs same-subject CVE, distinct base reference and verified `dockerfile.path`; lineage/build equivalence unverified. `cat:1723-1798; rep:47; vdt:16` |
| ENV-24 | PARTIALLY_SUPPORTED | runtime parent and compatibility | Conditional base route; interpreter ownership, ABI/extension and rebuild verification missing. `cat:1800-1875; rep:48` |
| ENV-25 | PARTIALLY_SUPPORTED | app parent without upstream context | Explicit base route conditional; same-reference rebuild/overwrite mode unsupported by the Death profile. `cat:1877-1950; rep:49; gaps:18` |
| ENV-26 | PARTIALLY_SUPPORTED | custom lineage with controlled source | Explicit base route conditional; Dockerfile/build-context equivalence and corrected parent provenance unverified. `cat:1952-2025; rep:50; gaps:18` |
| ENV-27 | UNSUPPORTED | source install provenance | Source build/install deferred; applicability rule exists but no validated execution route. `cat:2027-2100; rep:51; gaps:15` |
| ENV-28 | UNSUPPORTED | vendored source vs standalone install | Source patch/build deferred; a file path is not proof of replacement support. `cat:2102-2175; rep:52; gaps:16` |
| ENV-29 | UNKNOWN | abstention, conflicts, alternatives | Label-only evidence supports no route; this maps to `INSUFFICIENT_EVIDENCE`, not to a remediation choice. `cat:2177-2250; rep:53; interface:33` |
| ENV-30 | PARTIALLY_SUPPORTED | independent alternative routes | Both mechanism families are conditional; no approved tie-break; independent evidence for both routes required. `cat:2252-2325; rep:54; vdt:22` |

## Identified problems

- The catalog/report use `SUPPORTED_CONDITIONAL`/`PARTIAL`, not the four requested classes; without normalization, `SUPPORTED` can be misread as verified execution (`environment_catalog.json:42-47`; `compatibility_report.md:9-12`).
- Framework `research_coverage` entries can be mistaken for implementation support; RD-05 selectors report applicability only and map to very few existing routes (`rd05_implementation.md:16-21`; `rd06_capability_gaps.md:5-11`).
- PARTIALLY_SUPPORTED groups two different situations: recognized family with incomplete evidence (ENV-14/15/17/19/23/24/26) and a specifically unsupported subtype or generation prerequisite (ENV-05/16/20/21/25/30).
- Unsupported mechanisms are sometimes implicit in a broader category label (Pacman, pip/npm/gem/Composer/Conda/Mamba, source build, fused code, implicit/overwrite) and should be named explicitly.
- ENV-29 is a compatibility `UNKNOWN` by design but has a known decision semantics (`INSUFFICIENT_EVIDENCE`); conflating these would turn abstention into a coverage claim.
- No case has runtime verification or a pinned artifact identity, so no support class should be promoted to an outcome claim.

## Recommended corrections

- Publish downstream results with the four requested labels plus a separate `definition_coverage` versus `implementation_capability` field; keep `SUPPORTED` explicitly conditional.
- For every PARTIALLY_SUPPORTED case, record the precise blocker: applicability evidence, assembler readiness, or an unsupported sub-mechanism; do not infer support from a taxonomy label.
- Preserve distinct states for `UNSUPPORTED_MECHANISM`, `INSUFFICIENT_EVIDENCE` and `MULTIPLE_ALTERNATIVES`; do not assign a tie-break for ENV-30 or any remediation strategy or expected outcome for any case.
- Before any future execution claim, pin tag/digest/architecture/installed version and verify actual ownership, frontend, lineage or placement from collector evidence; manager presence, filename and tag remain insufficient (`viper_decision_table.md:18-20`).
- Clarify the intended path for the revision-root RD-06 gaps file if one is expected; current evidence reviewed is the `rd05_implementation_offline/` copy.

## Unresolved uncertainties

- Exact image digest, tag, architecture and installed version for all 30 cases; all fixtures remain unbuilt and repository candidates uninspected.
- Real frontend/manager availability for ENV-01/04/05 and command-contract validation for APK/DNF/RPM.
- Property/BOM/lockfile resolution and regeneration semantics for ENV-14/15/17, including multi-consumer impact.
- Embedded replacement feasibility for ENV-20/21 and source/build control for ENV-22; no original build context is supplied.
- Base-image lineage, `FROM` equivalence and same-reference rebuild/overwrite behavior for ENV-23–26.
- Whether deferred mechanisms will be implemented in RD-06; no implementation commitment is documented.
- No live collector, validator or container run was performed here; offline RD-05 verification results are reported evidence only (`rd05_implementation.md:25-31`).
