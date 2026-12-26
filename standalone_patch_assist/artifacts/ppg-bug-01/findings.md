# Reproduction findings (incomplete)

Fresh input: `fresh/evidence_bundle.json`, collected from `output/trivy/before/scan_2026-10-24_Tz4d6.json` with selected CVE-2018-17199 and image reference in the usage guide. Collector returned COLLECTED; the fresh bundle passed validation.

The default fresh collection ran only trivy-import (50 observations), whereas the accepted B01 additionally ran component-identity and trivy-image-binding (77 observations). The fresh projection contains 46 identities, many unresolved repetitions for the five Apache package identities. The formatter serializes these repeatedly with separate subject IDs; identity_context alone occupies about 17,835 JSON characters. `_fit` cannot trim it, so the formatted output exceeds its 24,000-character internal bound (approximately 28,020 characters). Full identifiers and provenance remain in the bundle.

Diagnostic only: an in-memory grouping of identical unresolved identity attributes with all subject IDs retained reduced the prompt sufficiently to continue without modifying source. This exposed a second blocker: PATCH_PROMPT_INPUT schema validation reports missing `collected_facts.component.data.ecosystem` and `installed_version`. The nested `generation_readiness` says READY but overall status and mode remain INFORMATION_REQUIRED due to schema_validation_gap. Grouping alone would not satisfy the requested acceptance, and replacing the fresh input with the accepted bundle would conceal this difference.

No source changes, actual remediation, or live scan were performed. Root cause of the missing aggregate fields and a safe correction remain to be established. Regression tests and B01–B03 regeneration have not been performed; acceptance is not met.
