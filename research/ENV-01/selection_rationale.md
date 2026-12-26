# ENV-01 — Selection rationale

Status: DATASET_DESIGN_REVIEW_PENDING

## Unit and selection policy
The experimental unit is an environment snapshot and one scoped primary component. Related packages, runtime, consumers and application constraints are evidence context. The stratum is a sampling quota, not an expected strategy label. Selection is purposive to exercise differences in installation, dependency control, artifact shape, image inheritance, source access, constraints and missing evidence; it is not a representative sample of all container images or vulnerabilities.

## Source priority and observed limits
1. Existing local images: the selected workspace lacks a Docker CLI; the researcher's workstation inventory could not be inspected. No count or current local ownership is inferred. Ask the researcher to supply a read-only image inventory and compare candidates before acquisition.
2. Existing documentation: ENV-01 preserves a historical EXP-01 candidate based on first_report.md (historical image label and primary component) and rd04_implementation(2).md (dpkg and lack of proven frontend; partial/freshness limits). Do not reuse old strategy labels in model input. The underlying historical image/bundle was not inspected in this task. If it cannot be retrieved without acquiring the image, substitute a documented, supported Debian-family fixture after SA approval; keep the same sampling intent and record the substitution.
3. Official image repository candidates: the public repository descriptions were checked; no specific tag, platform manifest, package contents or digest was selected. Repository-only notation is not an instruction to obtain an image.
4. Controlled synthetic fixtures: use neutral components or deliberately described layouts when a public image cannot reliably establish version control, embedded structure, lineage or source availability. These are blueprints, not existing builds. No CVE, vulnerable release or exploit is chosen. A later researcher-approved synthetic correction record may support decision tests, but must be labeled synthetic and not presented as real vulnerability remediation.

## Source references
- rd05_implementation.md, Supported rules and Remaining RD-06 work: report of conditional mappings, 160/160 offline regression and synthetic case limitations.
- rd04_implementation(2).md, W02 correction and FA04 verification: graph-only readiness limitation, legacy compatibility and OS frontend limitations.
- decision(1).py, _OS_MANAGERS and _MANIFESTS: submitted RD-04 source snapshot, not a claim about uninspected current working tree.
- first_report.md, RD-02 impact matrix: historical EXP-01 offline candidate, evidence PARTIAL, runtime freshness UNKNOWN.
- Official repository candidate descriptions (metadata only):
- https://hub.docker.com/_/alpine
- https://hub.docker.com/_/archlinux
- https://hub.docker.com/_/debian
- https://hub.docker.com/_/fedora
- https://hub.docker.com/_/node
- https://hub.docker.com/_/php
- https://hub.docker.com/_/python
- https://hub.docker.com/_/ruby
- https://hub.docker.com/_/ubuntu

## Design decisions
- Target 30 exactly, allocated across eight primary strata. More than one environmental characteristic may apply, but each case is counted once.
- Keep one archived case to reduce unnecessary acquisition. The six OS slots comprise four official repository candidates, one synthetic minimal RPM design and one historical candidate. The rest are controlled fixture designs; several have verified official repository *families* as possible bases. The official source does not prove target component installation.
- Default proposed platform is amd64 for resource consistency; two arm64 designs are optional subject to compatible inventory and hardware. Architecture is UNKNOWN as an observed fact in every case.
- Rich, partial and sparse evidence designs vary across groups. Even a rich environment snapshot is not proof of candidate availability or generation readiness.
- Reusing component names across strata (e.g., package-owned vs inherited) tests evidence-grounded distinctions rather than relying on labels.
- ENV-29 and ENV-30 explicitly test when a single decision may be inappropriate.
- No actual image tag/digest or installed version is fabricated. The only historical tag is the one quoted from the existing report.

## Research validity
Separate coverage (does the taxonomy describe the case?), applicability (does evidence support a rule?), capability (does the implementation support the mechanism?), readiness (are proposal inputs complete?), and eventual outcome (requires separate verification). Missing evidence is not evidence a tactic is impossible. An unsupported mechanism is not a failed remediation. Preserve all denominators: 30 environments; 150 planned case/profile evaluations; number of valid proposals conditional on applicability and readiness. Synthetic cases can assess functional behavior, not estimates of real-world correction success.

The design catalog is never serialized into EvidenceBundle or prompt context. Permit only independently validated frozen environmental facts, their provenance/missingness, the scoped component identity and matched controls to enter profile input. Exclude stratum, case name, rationale, intended test characteristic, planned evidence and completeness label, research coverage, compatibility assessments, design limitations that contain compatibility judgments, and expected-outcome fields. Case identifiers should be opaque and independent of strategy labels in model-facing input.

Two researchers independently review expected applicability and evidence sufficiency before seeing generated results, with disagreements preserved. Store these labels outside evidence/controls and do not derive them solely from strata. The same frozen snapshot, target component, controls, evidence policy and profile version must be used for matched comparisons. If a profile requires a field not collected, record that limitation rather than augmenting only that profile's input. No expected strategy, candidate version, CVE, script or outcome is assigned here.

## Delegation and verification
Three bounded read-only design workers proposed package/environment, dependency/artifact and base/source/boundary cases. The orchestrator reconciled the proposals with the historical record, capability report and official repository metadata; the final cases were standardized and checked for counts/unique IDs/required fields/neutral evidence. No worker was asked to execute anything or inspect a live target. A separate read-only reviewer confirmed the allocation, field consistency, unique identities, unverified tag/version handling and evidence/label separation, and requested the input allowlist and provenance-count clarification incorporated above.
