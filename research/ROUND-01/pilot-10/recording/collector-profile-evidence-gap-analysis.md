# Pilot-10 profile evidence gaps

Read-only analysis of target-bound EvidenceBundles from `viper-replay-target-bound-20261223T184307Z`. No new scan or collection was run for this note.

## Collector evidence present/absent

Across all 10 Bundles there are zero observations for `source.path`, `dependency.graph`, `dockerfile.path`, and `build.command`; there are also zero `image.derived_from`, `image.supersedes`, and `candidate.applies_to_image` relations. The collection inputs represented by these Bundles are Trivy import and package/repository evidence. They do not include a source tree, dependency manifest, Dockerfile/build record, or verified image lineage.

The collector does have Build Context and Dependency Graph support. `BuildContextAdapter` accepts Dockerfile, build, dependency declaration, and base-image lineage records (`standalone_evidence_collector/providers/adapters/build_context/adapter.py:261-275`). The local acquisition code records explicit gaps when dependency declarations or Dockerfiles are not discovered (`standalone_evidence_collector/acquisition/local.py:535-544`). These providers cannot make up source/build/lineage facts from a Trivy package report.

## Profile gates

- **FOB-31:** The profile requires a distinct package addition, verified correction, compatibility, and availability (`research_profiles/fixing_outside_the_box/decision.py:244-279`). Seven cases have verified correction and compatibility relations, but their candidate is the corrected version of the affected package itself, so it is not a distinct necessary component. ENV-03 and ENV-08 have no verified correction relation; ENV-27 has no verified `finding.affects` relation. This is mostly applicability/data scope, not a missing collector feature for the seven cases.
- **Ponta:** Seven cases have verified correction and compatibility but cannot establish dependency-control suitability because there is no `source.path`/dependency manifest context. ENV-03 and ENV-08 lack verified correction/compatibility relations; ENV-27 also lacks the finding-to-component binding. The collector supports dependency declarations when source/manifest input is supplied, but this pilot input has none.
- **Death:** `IMPLICIT_UPDATE` requires verified same-tag image lineage, corrected-candidate presence in the newer image, target identity, and original rebuild context (`research_profiles/death_is_not_the_end/decision.py:131-145`). The Bundles contain no image lineage, Dockerfile, or build command records. Trivy package findings alone do not establish upstream image history or downstream rebuild context.
- **Zero-Shot:** after increasing its Bundle input limit, all ten runs pass size validation but remain `INFORMATION_REQUIRED` because `source.path` code context is absent.

## Zero-Shot rerun

The configured limit is now 262,144 bytes. All 10 target-bound Bundles, 120,240–139,385 canonical JSON bytes, produced an `INFORMATION_REQUIRED` prompt. None is READY. See `zero-shot-limit-raised-20261223T190800Z.md` and its JSON sidecar.

## Correction about forced controls

The first cross-profile replay reused per-profile controls from `replay4-*`. In particular, it forced `FOB-31`, `UPDATE_SUITABILITY`, and `IMPLICIT_UPDATE` across cases. Therefore the initial 0/10 results described those requested routes, not each profile's unconstrained route selection. A later replay with `fix_strategy` unset returned `MULTIPLE_ALTERNATIVES` for FOB in all ten cases (FOB-01/FOB-03 and other routes; no approved tie-break), while Ponta and Death remained `INSUFFICIENT_EVIDENCE`. See `profile-natural-route-20261223T191300Z.md` and its JSON sidecar.
