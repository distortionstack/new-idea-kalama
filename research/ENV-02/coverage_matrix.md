# ENV-01 — Coverage matrix

> Design only. Cells indicate intended test characteristics, not observed or expected classifications.

| Stratum | Target | Proposed |
|---|---:|---:|
| OS package | 6 | 6 |
| Language package | 4 | 4 |
| Environment package | 2 | 2 |
| Dependency | 5 | 5 |
| Artifact | 5 | 5 |
| Base image | 4 | 4 |
| Source installation | 2 | 2 |
| Boundary | 2 | 2 |
| **Total** | **30** | **30** |

| Case | Environment | Main characteristic | Primary component | Evidence design | VIPER planning compatibility |
|---|---|---|---|---|---|
| ENV-01 | Historical Debian-family package record | Package database identity versus available management frontend | openjdk-8-jre-headless | PARTIAL | PARTIAL |
| ENV-02 | Ubuntu distribution-managed utilities | Different distro policy within Debian package ecosystem; scoped maintenance | locales | RICH | SUPPORTED_CONDITIONAL |
| ENV-03 | Alpine minimal userland | Different package database and minimal environment | ca-certificates | RICH | SUPPORTED_CONDITIONAL |
| ENV-04 | Fedora RPM with frontend | RPM database versus frontend identity | file | RICH | SUPPORTED_CONDITIONAL |
| ENV-05 | Enterprise Linux minimal frontend | Package ownership without assured frontend and constrained repository access | gzip | PARTIAL | PARTIAL |
| ENV-06 | Arch rolling-release package environment | Rolling-release package database and repository snapshot semantics | jq | RICH | UNSUPPORTED |
| ENV-07 | Python isolated environment | Language installation ownership distinct from OS Python | packaging | RICH | UNSUPPORTED |
| ENV-08 | Node environment-managed module | Runtime package installation vs project dependency edit | lodash-es | RICH | UNSUPPORTED |
| ENV-09 | Ruby installed gem environment | Gem ownership and runtime compatibility | rake | RICH | UNSUPPORTED |
| ENV-10 | PHP vendor dependency managed by Composer | Vendor installation evidence without available declaration control | psr/log | PARTIAL | UNSUPPORTED |
| ENV-11 | Conda-managed distribution | Environment-level package ownership and solver/channel dimensions | numpy | RICH | UNSUPPORTED |
| ENV-12 | Mamba-managed environment | Manager frontend identity, platform variant and compatible metadata | pyyaml | PARTIAL | UNSUPPORTED |
| ENV-13 | Maven direct declaration | Direct literal declaration and resolved identity linkage | fixture-direct-core | RICH | SUPPORTED_CONDITIONAL |
| ENV-14 | Maven property-managed dependency | Version is controlled by property rather than a literal dependency declaration | fixture-property-core | RICH | PARTIAL |
| ENV-15 | Maven centrally managed catalog | Central authority, multiple consumers, single primary component | fixture-central-core | RICH | PARTIAL |
| ENV-16 | Transitive graph without controlled manifest | Graph establishes relationship while source.path/declaration control is absent | fixture-transitive-core | PARTIAL | PARTIAL |
| ENV-17 | Node lockfile-controlled resolution | Declarative range versus locked resolution and consistency | fixture-locked-core | RICH | PARTIAL |
| ENV-18 | Standalone library | Independent artifact identity and replaceable location | fixture-standalone-core | RICH | SUPPORTED_CONDITIONAL |
| ENV-19 | Packaged application archive | Whole application identity versus internal dependencies; primary is the application package | fixture-packaged-app | RICH | PARTIAL |
| ENV-20 | Nested embedded artifact | Inner component identity versus parent deployment unit | fixture-embedded-core | PARTIAL | PARTIAL |
| ENV-21 | Prebuilt software distribution | Complete installed distribution without source, ABI/platform constraints | fixture-prebuilt-product | RICH | PARTIAL |
| ENV-22 | Merged or relocated library code | Component attribution when no independent file exists | fixture-relocated-core | PARTIAL | UNSUPPORTED |
| ENV-23 | OS parent image lineage | OS base role and inherited component; accessible child recipe | ca-certificates | RICH | PARTIAL |
| ENV-24 | Language runtime parent image | Runtime base role and application compatibility constraints | Python interpreter | RICH | PARTIAL |
| ENV-25 | Application parent image | Application base identity while upstream build context is unavailable | nginx | PARTIAL | PARTIAL |
| ENV-26 | Custom parent image with controlled source | Custom lineage with available parent AND child source metadata | fixture-org-ca-bundle | RICH | PARTIAL |
| ENV-27 | Documented source release installation | Source installation with documented provenance and build context | zlib | RICH | UNSUPPORTED |
| ENV-28 | Vendored source integrated into host build | Project-controlled vendored code versus standalone source install | libpng | RICH | UNSUPPORTED |
| ENV-29 | Deliberately incomplete component identity evidence | Component label only; no reliable ownership or source attribution | fixture-unknown-core | SPARSE | UNKNOWN |
| ENV-30 | Independent alternative management paths | Multiple plausible routes for one component instance, not unrelated duplicates | fixture-multi-route-core | RICH | PARTIAL |

## Cross-framework coverage
All 30 cases use the same evidence/controls across all five profiles (150 potential case/profile pairs, not 150 independent environments). Not every profile must produce a decision or a prompt.

| Stratum | VIPER Default | Self-Patch | Fixing Outside the Box | Ponta et al. (Eclipse Steady) | Death Is Not the End |
|---|---|---|---|---|---|
| OS package | Package owner and actual frontend distinctions | Targeted versus broader transaction scope and package ownership | Version-adjustment and component ownership applicability | Dependency/candidate compatibility evidence; construct-level metrics not assumed | Origin in inherited or child-managed layers; no lineage inference |
| Language package | Language-managed installation versus declaration control | Package/runtime ownership, targeted installation procedure and limitations | Installation or version-adjustment applicability | Resolved dependency and candidate suitability where supported; no AST assumption | Layer provenance where documented; runtime presence alone is insufficient |
| Environment package | Environment manager and environment ownership coverage | Installation procedure coverage beyond documented package routes | Environment/version adjustment and installation evidence | Environment dependency constraints; paper-specific metrics require additional evidence | Base or child environment origin only when evidenced |
| Dependency | Controlling declaration, graph and resolved component | Targeted component scope versus wider update impact | Version adjustment and dependency/control evidence | Candidate compatibility and dependency declaration; AST/reachability deferred | Inherited versus child-built component only if lineage documented |
| Artifact | Artifact identity, placement, parent/child packaging and ownership | Targeted installation scope; source and placement evidence | Artifact replacement or related tactic applicability from verified facts | Dependency and candidate evidence when attributable; no code-status inference | Overwrite or other lineage mode only if parent relationship evidenced |
| Base image | Base-image role and verified lineage/control | Targeted vs broad update applicability to inherited components | Version/environment changes and rebuild applicability | Candidate suitability if dependency evidence exists; no forced mapping | Implicit/explicit/overwrite distinctions and original-context limitations |
| Source installation | Installation origin and available build context | Documented source installation and targeted scope | Source/build tactic applicability and source provenance | Dependency and candidate evidence; construct-level analysis not implemented | Parent/child installation origin if available |
| Boundary | Abstention, conflicts and independently supported alternatives | No forced selection with missing or ambiguous route evidence | No label-only selection or forced tactic | No forced candidate ranking or inferred code status | No assumed lineage or forced lifecycle classification |

## Evidence design balance

- PARTIAL: 8 cases
- RICH: 21 cases
- SPARSE: 1 cases

## Duplication checks
- OS cases vary distro and manager/frontend; ENV-01 differs from ENV-02 by historical incomplete evidence and current tool availability. ENV-04 versus ENV-05 separates standard and minimal RPM frontends.
- ENV-08 contrasts runtime installation with ENV-17 project lockfile; ENV-07 differs from ENV-24 inherited interpreter.
- ENV-19 whole application, ENV-20 nested component, ENV-22 merged code are distinct deployment units.
- ENV-23–26 vary parent role and source availability; ENV-27 versus ENV-28 distinguishes separate source installation from integrated vendored source.
- ENV-29 is a sparse negative control; ENV-30 has one linked instance and multiple potentially applicable routes, not two independent target components.
- Repeated component labels or ecosystems in different strata are intentional contrasts; case IDs and characteristic/component pairs are unique.
