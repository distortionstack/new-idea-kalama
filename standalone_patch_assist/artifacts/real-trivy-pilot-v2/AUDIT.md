# Real Trivy Pilot audit

## Root cause

The previous pilot was not a collector result. `build_real_trivy_pilot.py` reset
`observations` and `provider_results` to empty and then hand-created four
observations (`:106-120` in the previous version). The collector/scheduler and
assembler preserve provider results when they are supplied; the bypass was the
coverage defect.

After the fix, the pilot invokes `TrivyImportAdapter` with the CVE selector and
binds its output to the host-pinned source (`build_real_trivy_pilot.py:116-151`).
The bundle now contains 28 observations and one provider result. It includes
`component.purl`, `component.version`, `component.location`,
`vulnerability.fixed_version`, `scanner.finding`, target identity, and
provenance. `artifact.url` and replacement `artifact.digest` remain absent
because the Trivy report does not provide them; the local JAR evidence remains a
separate, unverified candidate input.

## Identity result

The two Log4j paths are two component instances with one canonical component
material. The profile code previously counted instance IDs as different
components. `component_identity_groups` and `collapse_component_evidence`
normalize only identical declared component material and retain each location
(`resolution.py:28-57`). Different component material remains ambiguous.

The new replay no longer rejects VIPER/Self-Patch/FOB merely because the two
instances exist. They still do not generate a prompt: VIPER lacks a supported
remediation route, Self-Patch has no applicable approved route, FOB returns
unresolved alternatives, Ponta lacks verified candidate correction/compatibility,
and Death lacks verified candidate correction/lineage.

## Historical reuse

Reusable historical evidence:

- baseline and after Trivy reports in `/home/distorion/Downloads/solr-baseline-trivy.json`, `solr-jar-only-trivy.json`, and `solr-full-upgrade-trivy.json`;
- six `log4j-core` 2.16.0-era JAR artifacts with Maven SHA-1 matches and calculated SHA-256 values ([README.md](/home/distorion/kalama-labs-area/new-idea-kalama/log4j-evidence-pack-v2/README.md:102));
- nine installed-JAR locations and runtime inventory ([README.md](/home/distorion/kalama-labs-area/new-idea-kalama/log4j-evidence-pack-v2/README.md:227));
- historical prompt bundles with 43 observations and four provider results, such as `next-02/after/B02_ARTIFACT_REPLACEMENT`.

Unmapped or unverified: candidate correction relation, availability, dependency
compatibility, publisher signature/sidecar SHA-256, Log4j-specific patch execution
result, exporter regression, and raw smoke-query artifact. These cannot be
promoted to `VERIFIED` by reusing historical files.

## Verification

The pilot bundle validates, host authority accepts exactly two `finding.affects`
relations, and default resolution accepts zero. No patch, exploit, scan, or LLM
was run.
