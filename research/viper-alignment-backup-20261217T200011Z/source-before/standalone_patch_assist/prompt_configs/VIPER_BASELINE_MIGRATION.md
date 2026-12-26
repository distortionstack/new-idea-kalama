# VIPER classification baseline migration — BLOCKED draft

## Status and authority

The user supplied the 4-parent/16-child hierarchy for D01. The accompanying
`viper_taxonomy_inventory.json` preserves that inventory and the FIX_STRATEGY
root. It is **not a T01 taxonomy**: all `definition` fields and `cardinality`
are null because no approved classification definitions or cardinality were
found. Do not pass it to the taxonomy loader, present it as a valid taxonomy,
replace nulls with placeholders, or use a synthetic taxonomy as VIPER data.

The production contract recognizes four selectable strategy IDs
(`../contracts/v1/patch-prompt-input.schema.json:241-242`; `../templates/base.py:10-15`).
It receives an already selected strategy; `../templates/base.py:292-298`
explicitly states compatibility validation does not infer one. The four
strategy template `summary` fields describe *proposal generation*, not approved
classification definitions. They cannot safely be presented as definitions of
observed methods without interpretation and approval. The original code does
not establish the user-provided 16 subtypes, their boundaries, or whether a
method gets one versus multiple categories. FIX_STRATEGY itself also needs a
T01 definition if represented as the root category.

Four source summaries and their relevant evidence instructions are:

| Requested category | Source of operational summary | Related proposal evidence |
|---|---|---|
| PACKAGE_CHANGE | `../templates/package_change.py:1-8` | `../templates/package_change.py:9-16,46-63` |
| DEPENDENCY_CHANGE | `../templates/dependency_change.py:1-8` | `../templates/dependency_change.py:9-16,46-62` |
| ARTIFACT_REPLACEMENT | `../templates/artifact_replacement.py:1-8` | `../templates/artifact_replacement.py:9-16,46-62` |
| BASE_IMAGE_CHANGE | `../templates/base_image_change.py:1-8` | `../templates/base_image_change.py:9-16,46-59` |

The 16 exact child IDs and their parent links are recorded in the JSON
inventory; each lacks an approved definition, inclusion/exclusion criteria,
evidence requirements, decision guidance, examples and counterexamples. The
four parent IDs have proposal evidence above, but no approved classification
category definitions or complete classification criteria. No authoritative
classification definition was found for FIX_STRATEGY. Examples in existing
production fixtures are not automatically category examples or counterexamples.
Empty T01 arrays would mean no supplied guidance, not an approved empty policy.

## Prepared modules and provenance

`viper_baseline_modules.json` is a standalone registry snapshot because the
existing loader accepts one registry file. All pre-existing module identities,
versions and content are retained unchanged; five new entries are appended.
`viper_baseline_draft.json` resolves against this registry. It is a draft profile,
not an approved VIPER taxonomy. The binding `t03.taxonomy` accepts the taxonomy
provided at composition time; it does not pin VIPER identity. A caller must
supply and independently verify the eventually approved VIPER taxonomy ID,
version and content hash. The profile must not be treated as approved while the
taxonomy and applicability of imported context remain unresolved.

| Destination | Source and migrated content | Transformation / status |
|---|---|---|
| `t03.task@1.0.1`, `t03.policy@1.0.0`, `t03.constraints@1.0.0` | Existing T03 registry entries; approved classification task and constraints | Reused unchanged; system invariants also remain outside the profile in `../prompt_composition.py:25-42`. |
| `t03.taxonomy@1.0.0`, `t03.evidence@1.0.0`, `t03.output@1.0.0` | Existing T01/T02/T03 bindings and classification response contract | Reused unchanged; evidence review remains external. |
| `viper.policy.evidence@1.0.0` | `../templates/base.py:39-42`, the first three COMMON_INSTRUCTIONS | Verbatim strings joined with spaces; no candidate selection or command-generation instruction migrated. |
| `viper.context.package@1.0.0` | `../templates/package_change.py:9-12`, factual_evidence | Verbatim strings joined with newline; untrusted context data, not category rules. |
| `viper.context.dependency@1.0.0` | `../templates/dependency_change.py:9-12`, factual_evidence | Verbatim strings joined with newline; untrusted context data, not category rules. |
| `viper.context.artifact@1.0.0` | `../templates/artifact_replacement.py:9-12`, factual_evidence | Verbatim strings joined with newline; untrusted context data, not category rules. |
| `viper.context.image@1.0.0` | `../templates/base_image_change.py:10,12`, factual_evidence entries 1 and 3 | Verbatim strings joined with newline; candidate-specific entry 2 omitted because this task classifies observed methods. |

These sources describe proposal evidence, not independently approved
classification policy. Human review must approve their applicability to
classification and check for leakage before this draft is used for research.
The full migrated text and hashes are in the registry entries. Case evidence is
not embedded: it is supplied through a reviewed, hash-verified T02 projection
(`../classification_projection.py:1-6,86-100`).

## Controls, unresolved boundaries, and approval

* COMPONENT_ORIGIN is an explicit origin control, checked for compatibility
  with the *selected* template (`../templates/base.py:403-418`), not a proven
  classification label. Strategy-specific explanations are at line 19 of
  each of the four template files.
* FIX_SOURCE describes candidate-source provenance and trust; FIX_SELECTION_POLICY
  constrains prospective candidate choice. Their strategy-specific wording is
  at lines 21-25 of each template. They are not automatically criteria for
  classifying an already observed remediation, so they are not imported as
  classification policy. Allowed prospective selection policy values appear in
  `../templates/base.py:31-37` and the input schema at line 242.
* The package template is specifically for OS packages
  (`../templates/package_change.py:1,8`), whereas the requested hierarchy also
  includes language- and environment-managed packages. The dependency template
  currently says Maven/Java (`../templates/dependency_change.py:27-29`), while
  the requested child inventory does not specify that restriction. These are
  scope differences requiring a decision, not evidence that either definition
  should be silently widened or narrowed.
* Decide and approve all 21 T01 definitions, `SINGLE` or `MULTIPLE` cardinality,
  inclusion/exclusion boundaries, evidence needs, examples/counterexamples, and
  how unsupported, ambiguity and insufficient evidence apply. Decide whether
  FIX_STRATEGY and other internal nodes are selectable: the existing T01/T03
  contracts do not provide a separate nonselectable-root flag. Confirm which
  existing proposal evidence is relevant without making installability or
  prospective candidate controls prerequisites for identifying past methods.
* T01 requires a nonempty definition for every category and a cardinality
  (`../contracts/v1/research-taxonomy.schema.json:8-13,22-29`). No conforming
  VIPER taxonomy, actual VIPER prompt, or VIPER manifest is produced until
  those missing decisions are approved. A synthetic composition test checks
  plumbing only and is not a research result.
