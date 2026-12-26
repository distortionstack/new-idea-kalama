# Real Trivy authority pilot

- Source: host-pinned `baseline-trivy.json`; SHA-256 is recorded in `source.sha256`.
- Authority: `TrivyFindingAuthority` requires external path+digest pin, trusted source, target identity, exact JSON pointer, unique Trivy finding, and same-report package UID/path corroboration.
- Collection: the CVE-selected `TrivyImportAdapter` output is retained (28 observations, 1 provider result); the earlier manual four-observation/zero-provider shortcut is gone.
- Verified relations: two `finding.affects` bindings (see `replay.json`). Candidate correction, availability, compatibility, and image lineage were not asserted.
- Legacy v1 and the prior v2 bundle were read only; this directory is a new pilot artifact.
- All five profile replays are recorded in `replay.json`; no LLM, patch, exploit, or scan was run.
