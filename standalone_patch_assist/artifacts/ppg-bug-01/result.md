# PPG-BUG-01 result

Fresh collection uses the guide's image reference, `output/trivy/before/scan_2026-10-24_Tz4d6.json` and CVE-2018-17199. `collection_report.json`, `validation_report.json`, `generation_report.json`, `final-fresh/evidence_bundle.json` and `final-output/final_prompt.txt` record the final run. Exact collected bundle equals the bundle exported with the prompt. Generation mode PATCH_GENERATION, generation readiness READY; v4 schema equals the prior accepted B01 schema.

Initially the same collect/generate workflow failed at about 28,020/24,000 characters. Fresh collection produced 50 observations using trivy-import; accepted B01 had 77 observations using component-identity, trivy-import and image-binding. Fresh unbound subjects yielded many repeated unresolved identity rows. The prompt now groups identical unresolved descriptions while retaining all subject references and leaving full projection and provenance intact. Essential fact references remain in the evidence map; see evidence_check.txt.

Each unbound observation has a subject proposal with component attributes. The selected name record's proposal now supplies missing ecosystem and version only for that same unresolved identity. Raw observation formatting retains proposal identifiers; previously discarding them created false conflicts among unrelated component names. Schema fallback now updates nested generation readiness consistently.

B01–B03 regenerated in sibling directories from their accepted EC-FIX bundles and accepted controls. Full suite: 377 passed, 1 skipped, 75 subtests. First attempt failed because the B03 report was absent from its historical Download path. The same preserved report was located under docs/lab and its SHA-256 matched the B03 provenance (5ca6c071f5fa52bee004ff85f9507cf15cb6f7ce491c8488d106eb5edccceda4). It was temporarily copied to that path solely for the regression run and removed afterward. Both test logs are preserved.

No live scan, remediation execution or LLM invocation occurred. Collector and response contract v4 were not changed. Full prompt limits still apply and acquisition completeness depends on provided sources.
