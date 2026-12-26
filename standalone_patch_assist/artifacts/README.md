# Representative prompt artifacts

The current regenerated benchmark artifacts are under
`evaluation-ppg-fix-01/{b01-package_change,b02-artifact_replacement,b03-dependency_change}/`.
Each directory contains the validated bundle, `patch_prompt_input.json`, readiness and
coverage reports, `final_prompt.txt`, and `evidence_reference_map.json` for manual trace review.

The representative B03 command-generation prompt is generated from the preserved real Trivy report:

- Report: `Download/trivy_NtNJP/trivy-vulhub-struts2-2.3.30.json`
- SHA-256: `5ca6c071f5fa52bee004ff85f9507cf15cb6f7ce491c8488d106eb5edccceda4`
- Supporting imported files: `didn't use/download/struts2-rootfs/usr/src/pom.xml` and `didn't use/download/ort-struts2-2.3.30/analyzer-result.json`
- Mode: `PATCH_GENERATION`
- Strategy: `DEPENDENCY_CHANGE`
- Objective: `PATCH_COMMAND_GENERATION`

The regenerated artifact is proposal-only. It contains command text for human review, never executes
commands, and was produced without Docker, network access, LLM calls, patch execution, or exploit execution.

`B03-dependency-change.prompt.txt` is retained as a pre-refactor historical artifact; it is not the
current command-generation output.
