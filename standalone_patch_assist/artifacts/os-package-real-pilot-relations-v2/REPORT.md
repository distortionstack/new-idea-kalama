# CVE-2021-2163 relation production replay

Bundle: `evidence_bundle.json` (fresh Collector output plus host-verified relations)

## Verified relations

- `finding.affects`: 1, `trivy-json-pointer-v1`; raw Trivy report is pinned to the host file and exact package UID/PURL/version.
- `candidate.corrects`: 1, `debian-security-tracker-v1`; Debian Security Tracker content was fetched and its digest/length were checked before matching CVE, package, release and version.
- `candidate.compatible`: 1, `debian-package-metadata-v1`; Debian Snapshot `Packages` content was fetched and checked for package/version, architecture, distribution, dependencies and installed-version difference.

The compatibility producer does not attach the candidate PURL to the installed component. That would create a false installed/candidate identity conflict; the candidate metadata remains relation evidence and availability evidence.

## Replay

- VIPER: `UNSUPPORTED_MECHANISM` — package ownership is evidenced, but the existing VIPER OS-manager allowlist does not include `dpkg`.
- Self-Patch: `SELECTED` / `PACKAGE_CHANGE` — one verified correction, availability and package compatibility; final prompt generated.
- FOB: `MULTIPLE_ALTERNATIVES` — multiple approved FOB tactics remain and the existing profile has no tie-break rule.
- Ponta: `UNSUPPORTED_MECHANISM` — correction and compatibility are verified, but dependency manifest/source-control evidence is absent.
- Death Is Not the End: `INSUFFICIENT_EVIDENCE` — no verified Dockerfile/build-context or image-lineage evidence.

Final prompts: **1** — `final_prompt_self_patch/final_prompt.txt` (Composer output; execution remains human-approval gated).

No LLM, patch, exploit or scan was run. The full machine-readable replay is in `replay.json`.
