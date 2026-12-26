# ROUND-01 preparation report

Status: PARTIALLY_COMPLETE_WITH_BLOCKERS. The ENV-02 catalog defines candidates, not established installations. `environment_manifest.json` and its CSV record all 30 case identities and preparation outcomes. No current runnable environment has been verified. ENV-29 is one locally created, explicitly synthetic neutral inventory fixture, not an installed environment and not a validated EvidenceBundle; its deliberately incomplete identity is retained. ENV-01 has one validated historical case-bound EvidenceBundle, referenced by file hash; its environment's present existence and freshness are unknown. ENV-02–ENV-28 and ENV-30 have neither a verified environment nor case-bound validated evidence.

`decision_matrix.json` and CSV retain all 150 positions. ENV-01 was evaluated offline under all five profiles using the same historical bundle and empty controls; results are limited to that historical evidence. The other 145 positions are NOT_ATTEMPTED, not failed profile decisions. Neither case labels nor expected outcomes were injected into the historical evidence. Detailed decisions and profile/code/evidence bindings are in `decisions/`. Capability restrictions and planning-level classifications are in `capability_gaps.md` and the referenced RD-06 / ENV-02 reviews; unsupported or partial mechanisms are not evidence of a case-specific failure.

Two explicitly synthetic integration prompts, VIPER and Self-Patch, are in `prompts/` and have E05 evaluation packets in `evaluation_packets/`. These are not case-based experiments. Human assessment is pending. No model inference or remediation execution was attempted. See the packet README for the E03 no-input sentinel and counting boundary.

The source dataset and archived evidence are referenced, not replaced. See `verification_report.md` for tests and verification scope, and `ROUND-02_HANDOFF.md` for remaining work.

## SA input continuation

See `continuation_report.md` and `inventory_reconciliation.md` for the SA input pack, live read-only local image metadata, 13 new partial synthetic fixture records, the preserved ENV-29 record, concrete ENV-13 collector attempt and remaining requirements. The manifest and CSV now include SA-required evidence and per-case attempts. No new validated case-bound EvidenceBundle or case-based prompt was established; earlier synthetic integration packets remain unchanged.
