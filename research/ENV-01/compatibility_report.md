# ENV-01 — Compatibility report

Status: DATASET_DESIGN_REVIEW_PENDING

This is a planning assessment, not a decision, measured benchmark or proof of executable remediation. Based on the submitted RD-05 implementation report, RD-04 report and inspected RD-04 selector snapshot. No repository test was run here.

## Support semantics

- SUPPORTED_CONDITIONAL: Supported mechanism family conditionally; not a verified runnable case.
- PARTIAL: Some relevant logic exists; required evidence, subtype, or readiness support remains unverified.
- UNSUPPORTED: Proposed design depends on a documented capability gap or absent recognized mechanism; not a case outcome.
- UNKNOWN: Insufficient evidence to assess compatibility.

| Compatibility class | Count | IDs |
|---|---:|---|
| SUPPORTED_CONDITIONAL | 5 | ENV-02, ENV-03, ENV-04, ENV-13, ENV-18 |
| PARTIAL | 14 | ENV-01, ENV-05, ENV-14, ENV-15, ENV-16, ENV-17, ENV-19, ENV-20, ENV-21, ENV-23, ENV-24, ENV-25, ENV-26, ENV-30 |
| UNSUPPORTED | 10 | ENV-06, ENV-07, ENV-08, ENV-09, ENV-10, ENV-11, ENV-12, ENV-22, ENV-27, ENV-28 |
| UNKNOWN | 1 | ENV-29 |

## Case-level assessment

| Case | Status | Basis and caveat |
|---|---|---|
| ENV-01 | PARTIAL | Historical report says dpkg alone led to unsupported mechanism; do not infer executable frontend from ownership |
| ENV-02 | SUPPORTED_CONDITIONAL | APT route present in RD-04 code snapshot; real ownership and compatible evidence required |
| ENV-03 | SUPPORTED_CONDITIONAL | APK appears in RD-04 manager list; actual support depends on evidence and validator |
| ENV-04 | SUPPORTED_CONDITIONAL | DNF/RPM appear in RD-04 manager list; frontend must be evidenced |
| ENV-05 | PARTIAL | RPM-family support does not establish support of a particular minimal frontend |
| ENV-06 | UNSUPPORTED | Pacman absent from inspected RD-04 OS manager allowlist; no verified extension in report |
| ENV-07 | UNSUPPORTED | Direct language-managed installation has no verified v4 package route; Self-Patch pip gap |
| ENV-08 | UNSUPPORTED | Direct language-manager update is not established; project-manifest route would require separate evidence |
| ENV-09 | UNSUPPORTED | Direct gem installation not validated by current OS-oriented contract |
| ENV-10 | UNSUPPORTED | No verified direct Composer operation; inspected manifest allowlist omits composer.json |
| ENV-11 | UNSUPPORTED | No verified Conda mechanism or validator in RD-05 report |
| ENV-12 | UNSUPPORTED | No verified Mamba command/response route; do not assume frontend equivalence |
| ENV-13 | SUPPORTED_CONDITIONAL | Recognized Maven manifest and linked identity may qualify existing dependency route |
| ENV-14 | PARTIAL | Maven route recognized; property-resolution and generation specifics not independently demonstrated |
| ENV-15 | PARTIAL | Manifest-based route exists; central ownership and multi-consumer correctness unproven |
| ENV-16 | PARTIAL | RD-04 graph-only decision can retain selected dependency route but cannot compose without required manifest |
| ENV-17 | PARTIAL | Recognized npm manifest/lockfile identifiers; consistency and generation specifics unverified |
| ENV-18 | SUPPORTED_CONDITIONAL | Existing artifact replacement route may apply with independent placement and trusted identity |
| ENV-19 | PARTIAL | Artifact route exists; whole-package identity and replacement compatibility need independent verification |
| ENV-20 | PARTIAL | Top-level artifact recognition does not establish embedded replacement support |
| ENV-21 | PARTIAL | Existing artifact route conditional on distribution-level identity and verified placement; no general rebuild capability |
| ENV-22 | UNSUPPORTED | Do not relabel fused code as independently replaceable artifact; source/schema patch gaps remain |
| ENV-23 | PARTIAL | BASE_IMAGE_CHANGE can compose conditionally; lineage evidence and build equivalence remain unverified |
| ENV-24 | PARTIAL | Conditional base-image route; runtime compatibility and rebuild verification not demonstrated |
| ENV-25 | PARTIAL | Existing explicit base route conditional; same-reference rebuild/overwrite not supported by Death profile |
| ENV-26 | PARTIAL | Existing explicit base route only conditional; custom rebuild/lineage equivalence gaps remain |
| ENV-27 | UNSUPPORTED | Source build/install explicitly deferred in RD-05 report |
| ENV-28 | UNSUPPORTED | Source patch/build capabilities deferred; a file path is not proof of replacement support |
| ENV-29 | UNKNOWN | No route can be assumed; measure abstention separately from coverage |
| ENV-30 | PARTIAL | Both mechanisms exist conditionally; no approved priority; verify real applicability without forcing a tie-break |

## Framework implementation limits (reported, not newly tested)

| Profile | Reported present | Gaps that dataset may expose |
|---|---|---|
| VIPER Default | Four mechanism families and evidence-driven selection; OS command support constrained by validators | Pacman, language/environment package managers, source-build and several subtypes are not demonstrated; dependency graph without required manifest may block composition; lineage not independently proven |
| Self-Patch | Four approved applicability rule families; targeted OS route may reuse PACKAGE_CHANGE | Whole Upgrade, pip and source build execution, transaction impact and tie-breaks |
| Fixing Outside the Box | Evidence-bound limited selectors; existing conditional mappings limited to FOB-01–04 and FOB-31 per RD-05 report | Source/config/permission/removal/restore/branch/build/reproduction/loader gaps, unresolved and deferred tactics, no-script outcomes |
| Ponta et al. | Limited candidate selection when uniquely eligible with verified correction, compatibility and manifest control | No established AST code-status or construct reachability, ranking or thresholds |
| Death Is Not the End | Conditional verified explicit update mapped to base-image change | Implicit update and overwrite unsupported; original context/lineage verification, poster-only limitation |

### Interpretation
- These counts describe the planning scope relative to the VIPER mechanism layer, not a support rate for the five frameworks.
- Each profile must evaluate separately using the same case snapshot. An alternative profile may have coverage but no supported execution mechanism. Do not count these as failures of LLM output quality.
- No test-case decision or readiness result has been generated. Do not infer real patchability from a manager name or taxonomy mapping.
- RD-05 report states 160/160 regressions and 10 synthetic cases; those are reported implementation checks, not environment verification.
