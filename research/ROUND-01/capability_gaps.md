# Capability observations

Source: [RD-05 offline capability gaps](../research_profiles_rd01/sa_revision_20261220/rd05_implementation_offline/rd06_capability_gaps.md). ENV-01 has a validated historical case-bound bundle; current runtime identity and freshness remain unverified. The remaining 29 cases lack validated case-bound evidence; their case-specific capability assessments and implementation-defect conclusions remain UNKNOWN. Matrix NOT_ATTEMPTED is an administrative availability state, not a selector decision.

Existing conditional supported routes are PACKAGE_CHANGE, DEPENDENCY_CHANGE, ARTIFACT_REPLACEMENT and BASE_IMAGE_CHANGE, subject to profile mappings and evidence. Alternative-profile rules can report unsupported mechanisms or multiple alternatives without selecting a route. Whole upgrades, source patch/build, configuration changes, removal, reachability analysis and certain image-update modes remain deferred or only partially supported as documented in the source. Missing evidence is not itself an implementation defect. No capability has been redesigned.

Independent offline integration checks use an explicitly synthetic test fixture, not dataset evidence; the fixture's fabricated test vulnerability and versions are not observations. VIPER and Self-Patch each composed a prompt. No inference or remediation execution was attempted.

## Recovery observations

An actual ENV-18 JAR is recorded in `evidence/ENV-18/real_image_inventory.json`; this does not establish a validated case-bound bundle or runtime use. Current-source structural observations are recorded in the manifest and remain unbound to image revisions. `trivy_report=None` is outside the collector input contract; its delayed rejection may register an identity before raising, a validation-order issue, not evidence that Trivy input can be omitted. ENV-29's controlled projection was blocked by automatic approval review; ENV-30 remains unassessed absent independently evidenced alternatives.
