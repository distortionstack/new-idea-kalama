# VIPER subject proposal binding follow-up

Task 2 resolves `vulnerability.id` observations because that was the observed
finding-to-component binding failure. It reuses the assembler's unambiguous
identity resolver and leaves the existing decision rules and evidence gates in
place; it is not a general normalization of all predicates or facts.

Follow-up (unverified impact): VIPER still indexes other `subject_proposal`
records by `discovery_ref`, rather than resolved identity. The existing bundle
contains proposals for `component.name`, `component.purl`,
`package.installed_version`, `scanner.finding`, `component.location`,
`artifact.media_type`, `artifact.digest`, and `target.image.reference`. Some
are relevant to subject-bound mechanism or base-image checks. They may be
missed when their discovery reference differs from the corresponding identity,
or incorrectly grouped if references collide. Candidate, component, instance,
and image subjects must remain distinct. Evaluate each predicate and fact form
against its provenance and existing rule before changing resolution; the
presence of a proposal alone does not prove a defect or applicability.

References: `research_profiles/viper/decision.py` (`_records`, `_subject`,
`decide`); `standalone_patch_assist/assembler/core.py`
(`_resolve_proposal_subject`); `standalone_patch_assist/artifacts/ec-fix-01/`
`B02_ARTIFACT_REPLACEMENT/evidence_bundle.json` (`observations`).
