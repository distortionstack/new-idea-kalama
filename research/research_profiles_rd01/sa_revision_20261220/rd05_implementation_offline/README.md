# RD-05 offline decision replay

This directory contains privacy-preserving, synthetic, offline replay artifacts for the implemented `self_patch`, `fixing_outside_the_box`, `ponta`, and `death_is_not_the_end` profile dispatch paths. The unchanged `viper` baseline is covered by the same focused test suite. No live inference, scanning, patch execution, exploit test, container action, production artifact, credential or `.env` value is included.

Each case directory stores the exact `evidence_bundle.json` and `controls.json` used for replay, the resulting `decision_result.json` and `decision_manifest.json`, and, only where generation was both selected and ready, the existing composer outputs including `final_prompt.txt`. `case_summary.json` records the decision state and prompt-composition outcome. `artifact_hashes.json` records SHA-256 values for every written file. `replay_verification.json` records byte-for-byte replay checks against the stored inputs.

The historical [rd05_offline](../rd05_offline/) artifacts are unchanged. They document the earlier all-`RULES_PENDING` baseline and must not be used as evidence for the implemented profile rules.

Source priorities: current `research_profiles/*/decision.py`, `definitions.json`, `mapping.json`, `references.md`, `standalone_patch_assist/profile_pipeline.py`, and the SA source notes in the parent directory.
