# Fixing Outside the Box mapping revision for SA

The 44 paper labels and hierarchy remain in `../fixing_outside_the_box/definitions.json`. The `execution_mechanism` column in `fob_capability_matrix.tsv` now permits multiple **conditional** VIPER mechanisms per tactic. Each conditional route still needs ownership, placement, a supported command contract and verification. These mappings are `VIPER_EXTENSION`, not the paper's decision rules. The paper defines six actionable major groups and special `NoSolu` in [§4.1.2, Fig. 2, pp. 7–9](https://arxiv.org/pdf/2503.23357#page=8).

| Preparation order | Tactics | Conditional routes and next requirement |
|---|---|---|
| Version adjustment | FOB-01–04 | Use `DEPENDENCY_CHANGE` for a controlled BOM, `PACKAGE_CHANGE` for verified OS ownership, `ARTIFACT_REPLACEMENT` for a verified independent file where applicable; validate downgrade and transaction impact. A label never proves ownership. |
| Configuration and permission | FOB-16–20 | Configuration and ACL changes need new validated contracts. FOB-19 is deferred because it requires an external grant authority. |
| Component removal | FOB-21 | OS package, BOM and file removal are separate possible routes; current four response validators do not authorize removal. Preserve dependency and functional checks. |
| FOB-31 necessary component installation | Distinct, available OS-package candidate with verified correction binding and target compatibility; install-only response validation | The current profile supports this narrow OS-package case. It must not select an upgrade of the already-installed affected package. Language package and source-build installation remain unsupported until their ownership and transaction contracts exist. |
| Whole Upgrade and other broad installation/build cases | Cross-profile capability work | These need separate installation/transaction contracts, verified environment ownership, impact scope and after-state checks. Do not infer them from a tactic's name. |
| Deferred | FOB-19, FOB-25, FOB-26, FOB-28 | Keep their definitions and evidence needs; no implementation in the baseline. |
| Non-actionable | FOB-35–44 | Keep each individual reason and evidence requirement. Each is representable without a script; no row alone establishes that no fix exists elsewhere. |

## Four labels requiring original examples

The [paper's Fig. 2](https://arxiv.org/pdf/2503.23357#page=8) names FOB-14 `patching miscellaneous`, FOB-22 `locking status`, FOB-33 `realigning components` and FOB-34 `renaming components`, but §4.1.2 gives no issue-level operation or executable selector for these leaves. The [authors' public repository](https://github.com/zly123987/remediation_study_issta25) contains analysis scripts and a README that describes a MongoDB-backed dataset; it does not expose labelled issue examples for these four leaves in the visible repository files. The paper's referenced concrete GitHub examples cover version upgrades, not these labels (§4.1.1 and §4.2.2–4.2.3). Thus these four remain `INSUFFICIENT_SOURCE` and `UNRESOLVED`; the next research step is obtaining the original labelled issue records or author clarification before proposing an executable rule.

This revision changes mapping preparation only. No mechanism, selector or script has been implemented.
