# VIPER baseline draft 0.2.0

Status: DRAFT_PENDING_HUMAN_APPROVAL. Source: LLM AI.pdf, pp. 24–39, and the expanded definition draft in the conversation. No production code changes.

Copy the four JSON files into `standalone_patch_assist/prompt_configs/`. Replace only `viper_baseline_modules.json` (all 15 original entries are retained unchanged; 12 draft modules are appended). Keep `viper_baseline_draft.json`, the original taxonomy file, T03 baseline, and synthetic profile unchanged. Use `viper_baseline_v02.json` as the new classification profile and `viper-taxonomy-draft-v02.json` as its separately supplied T01 input. Record and verify the taxonomy and projection identities/hashes as usual.

- `viper_definitions_reference.json`: complete definition reference for FIX_STRATEGY, CONTEXT and PROMPT_CONFIG, including patch-generation concepts. This is not a registry, profile or T01 input.
- `viper-taxonomy-draft-v02.json`: T01 taxonomy with 20 categories; earlier draft criteria retained, proposed custom-image precedence withdrawn. MULTIPLE and omission of the structural root remain provisional. No new approved taxonomy is claimed.
- `viper_baseline_modules.json`: original 15 entries plus three ecosystem context definitions, eight evidence group descriptions and one classification mechanism policy. The eight descriptions are static guidance, not collected facts, required fields or collection logic.
- `viper_baseline_v02.json`: 19 selected modules; uses all 11 new context definitions and the existing reviewed T02 projection binding. Reuses T03 task, policy, constraints and output, and the VIPER evidence policy. The four older strategy-specific context modules are kept in the registry but not selected in this profile.

The composer only supports classification-response-v1. Fix Selection Policy (six definitions), patch-generation Script Constraints (eleven), and patch-generation Output Requirements are stored in the reference file, not injected into a classification prompt. No new patch-generation profile or output contract is implied.

Validation: see validation.txt. Targeted isolated checks used the uploaded Python implementation, a collector serialization test double, and the frozen synthetic projection whose hash matches its supplied manifest. No live collector, model or full repository suite was run. The supplied definitions, cardinality, overlap, and evidence applicability require human review before research use. The synthetic fixture is not research data.
