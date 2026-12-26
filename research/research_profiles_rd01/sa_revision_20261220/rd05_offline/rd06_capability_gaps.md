# RD05 offline verification / RD06 gaps

All four alternative profiles return RULES_PENDING on the same existing synthetic fixture `standalone_evidence_collector/fixtures/valid/complete_partial_bundle.json`, including caller strategy controls. No execution mechanism or final prompt is produced. Each manifest records prompt_composition NOT_APPLICABLE and input/source/decision hashes; artifact_hashes.json records written-file hashes. Historical RD04 artifacts were not rewritten.

Unapproved rules are not mechanism gaps: Self-Patch SELF-WHOLE/OS/PIP/SOURCE proposals need versioned SA approval; FOB conditional capability mappings do not establish applicability; Ponta candidate ranking/thresholds/tie breaks remain unresolved; Death lineage/mode-selection rules remain unapproved. Sources: each profile's references.md and decision.py.

True deferred capabilities, as recorded in those sources:
- Self-Patch: whole upgrade, pip and source build; PACKAGE_CHANGE only conditionally covers targeted OS packages (references.md paragraphs 3–4).
- FOB: new command contracts/unsupported mechanisms; unresolved original procedures for FOB-14/22/33/34 need labelled issue records before selector design. FOB-19/25/26/28 remain deferred; FOB-35–44 retain individual evidence requirements (references.md).
- Ponta: AST/construct reachability; version metadata or network reachability cannot prove code status or suitability (references.md final paragraph).
- Death: original Dockerfile/build-context rebuild and lineage verification; current image mutation does not prove rebuild equivalence (references.md final paragraph).

Initial verification: 149 regression tests, 148 passed, one stale Self-Patch test expected unsupported dispatch. Owner notified for correction. Focused dispatch/pipeline/FOB/Ponta/Death: 24 passed. Existing baseline equality and legacy snapshot assertions passed in regression run. Profile directories and standalone_patch_assist are untracked in this checkout; git diff cannot establish task attribution for shared response/schema/executor files. No production code was edited by this verification task.

No live inference, patch execution, scans or containers were run. Owner corrected the stale Self-Patch expectation; final full regression rerun: 149/149 passed (regression.log). No remaining test blocker.
