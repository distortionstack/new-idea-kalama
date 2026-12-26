# Capability observations

Source: [RD-05 offline capability gaps](../research_profiles_rd01/sa_revision_20261220/rd05_implementation_offline/rd06_capability_gaps.md). ENV-01 has a validated historical case-bound bundle; current runtime identity and freshness remain unverified. The remaining 29 cases lack validated case-bound evidence; their case-specific capability assessments and implementation-defect conclusions remain UNKNOWN. Matrix NOT_ATTEMPTED is an administrative availability state, not a selector decision.

Existing conditional supported routes are PACKAGE_CHANGE, DEPENDENCY_CHANGE, ARTIFACT_REPLACEMENT and BASE_IMAGE_CHANGE, subject to profile mappings and evidence. Alternative-profile rules can report unsupported mechanisms or multiple alternatives without selecting a route. Whole upgrades, source patch/build, configuration changes, removal, reachability analysis and certain image-update modes remain deferred or only partially supported as documented in the source. Missing evidence is not itself an implementation defect. No capability has been redesigned.

Independent offline integration checks use an explicitly synthetic test fixture, not dataset evidence; the fixture's fabricated test vulnerability and versions are not observations. VIPER and Self-Patch each composed a prompt. No inference or remediation execution was attempted.
