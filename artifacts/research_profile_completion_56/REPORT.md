# Research Profile Completion — 56 Strategies

## Coverage

Repository snapshot: branch `main`, HEAD `12e5a969aade8f82a5a297017fcdc3f3e1d51f3a`. Per-file SHA-256 values for the five profiles, direct prompt configuration, pipeline, validator and relevant tests are recorded in the JSON report. Existing working-tree changes were preserved.

- Research records: **56/56**.
- Current generation status: **6 READY, 36 INCOMPLETE, 14 UNSUPPORTED**.
- READY: PACKAGE_CHANGE, DEPENDENCY_CHANGE, BASE_IMAGE_CHANGE, TARGETED_OS_PACKAGE, FOB-31, IMPLICIT_UPDATE.
- UNSUPPORTED FOB tactics: FOB-19, FOB-25, FOB-26, FOB-28, FOB-35, FOB-36, FOB-37, FOB-38, FOB-39, FOB-40, FOB-41, FOB-42, FOB-43, FOB-44.
- The full per-strategy definitions, source locations, provenance class, readiness, prompt contract, validation and blockers are in [research_coverage_56.json](research_coverage_56.json).

## Source findings

- **FOB:** Figure 2 p. 8 visually inspected from the arXiv v1 PDF. The local [definitions.json](../../research_profiles/fixing_outside_the_box/definitions.json) contains all 44 labels and hierarchy. These are observed taxonomy labels; a leaf label alone does not provide a patch-generation algorithm. FOB-31 is supported only through the clearly labeled VIPER extension for a distinct necessary component with verified relevance.
- **Self-Patch:** §II-D describes targeted acquisition, installation, then cleanup; whole upgrade is a comparator (not targeted patching). Package-manager examples do not prove local transaction readiness.
- **Ponta:** Code-status, reachability, and CS/DE/RBS/OBS require code and dependency analysis. Scanner metadata cannot substitute for those measurements.
- **DINE:** The official poster defines implicit update, explicit update, and overwrite as image-lifecycle modes. Operational prompt constraints are implementation additions; full-paper details remain not verified.
- **VIPER:** The four strategy definitions are verified against the approved local prompt configuration and are project-defined, not attributed to external papers.

## Real replay

The five normal CLI replays used the same CVE-2021-2163 EvidenceBundle and existing per-profile controls. Every command exited 0. `SELECTED` is separated from generation readiness; no LLM, Docker, patch, exploit or vulnerability scan ran.

| Profile | Decision | Prompt generated | Missing evidence |
|---|---|---:|---|
| viper | SELECTED / PACKAGE_CHANGE | Yes | apt/repository metadata or package transaction evidence |
| self_patch | INSUFFICIENT_EVIDENCE / — | No | applicability evidence for TARGETED_OS_PACKAGE |
| fixing_outside_the_box | INSUFFICIENT_EVIDENCE / FOB-31 | No | evidence required for FOB-31 |
| ponta | INSUFFICIENT_EVIDENCE / UPDATE_SUITABILITY | No | verified candidate correction and compatibility |
| death_is_not_the_end | INSUFFICIENT_EVIDENCE / IMPLICIT_UPDATE | No | evidence required for IMPLICIT_UPDATE |

**Final prompt count: 1. Verified patches: 0.** The single prompt is in `real_replay/viper/final_prompt.txt`; other profiles fail closed on current evidence.

## Limitations

Research-record completeness does not mean 56 runnable prompt configurations. FOB leaf labels are verified, but most leaf-specific procedures are not specified by the empirical taxonomy. DINE is poster-only. The generation validator still requires human review; prompts are proposals, not patches or proof of mitigation.

## Tests

- Focused FOB/DINE/config/composition pytest: **24 passed, 12 subtests passed**.
- `standalone_patch_assist` unittest suite: **229 passed**.
- `standalone_evidence_collector` pytest suite: **272 passed, 3 skipped, 23 subtests passed**.
- Full `standalone_patch_assist` pytest suite: **286 passed, 1 failed, 153 subtests passed**. The failure is `standalone_patch_assist/tests/contracts/test_patch_prompt_input_schema.py::PatchPromptInputSchemaTests::test_strategy_specific_required_fields` at line 107; the schema accepted a document after a strategy-required field was removed. The failing test and schema were not changed in this task.
