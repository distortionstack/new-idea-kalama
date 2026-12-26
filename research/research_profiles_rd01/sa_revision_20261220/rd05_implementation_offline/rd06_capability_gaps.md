# RD-05 implementation / RD-06 capability gaps

RD-05 implements deterministic, read-only applicability decisions for the four alternative profiles and keeps the existing `EvidenceBundle → Research Profile → DecisionResult → Mechanism Mapping → Existing Assembler → Existing Prompt Composer` architecture. All locally designed selector rules are marked `VIPER_EXTENSION`. No execution mechanism, collector behavior, LLM inference, response schema, production executor or historical artifact was changed.

## Supported now

- Self-Patch: `SELF-WHOLE-01`, `SELF-OS-01`, `SELF-PIP-01`, `SELF-SOURCE-01` report applicability from scoped evidence. Only `SELF-OS-01` maps to the existing conditional `PACKAGE_CHANGE` route.
- FOB: `FOB-01–13`, `FOB-15–18`, `FOB-20–21`, `FOB-23–24`, `FOB-27`, `FOB-29–32` report evidence-bound applicability. Conditional existing routes are limited to `FOB-01–04` and `FOB-31`; one-to-many alternatives remain explicit.
- Ponta: `PONTA-CANDIDATE-01` selects `DEPENDENCY_CHANGE` only for a unique correction- and compatibility-evidenced candidate with manifest/source control.
- Death: `DINE-MODE-01` maps only verified `EXPLICIT_UPDATE` evidence to `BASE_IMAGE_CHANGE`. EOL labels are outside the frozen EvidenceBundle predicate set and are not selectors.
- For every profile, missing evidence, conflicts, caller-control conflicts, multiple alternatives, and unsupported mechanisms remain distinct decision states. No unconditional `RULES_PENDING` remains on the alternative paths.

## Deferred to RD-06

- Self-Patch: whole-upgrade execution, pip-managed installation, source build/install, transaction-impact validation for broad changes, and any tie-break between multiple applicable approaches.
- FOB: source-patch contracts for `FOB-05–13`; configuration/permission contracts for `FOB-16–20`; removal contracts for `FOB-21`; restore, branch-switch, preprocessing, rebuild, reproduction and loader contracts for `FOB-23–24`, `FOB-27`, `FOB-29–30`, `FOB-32`; install/ownership validation beyond the conditional existing routes. `FOB-14`, `FOB-22`, `FOB-33`, `FOB-34` remain `UNRESOLVED` until original labelled issue records or author clarification exist. `FOB-19`, `FOB-25`, `FOB-26`, `FOB-28` remain `DEFERRED`. `FOB-35–44` remain non-script outcomes and never establish that no remediation exists elsewhere.
- Ponta: fix-commit AST code-status comparison, vulnerable-construct reachability, ranking weights, thresholds, tie-breaks and any claim that version metadata or network reachability proves code status or remediation success.
- Death: original Dockerfile/build-context rebuild equivalence, same-tag lineage verification for `IMPLICIT_UPDATE`, an approved `OVERWRITE` execution mechanism, full-paper page mapping beyond the available poster, and any selector for multiple applicable modes.

These gaps are deliberately represented as decision states, missing requirements, unresolved/deferred alternatives or absent mappings. They were not weakened to make a route composable.
