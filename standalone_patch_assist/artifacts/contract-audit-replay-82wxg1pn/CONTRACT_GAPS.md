# Evidence contract gaps and replay

This is a proposal, not a statement that these relationships exist in the replay bundle.

The v1 `Relation` schema has identity endpoints and evidence references, but its predicate enum does not define correction/applicability, verified candidate compatibility, prior artifact, or image lineage. The assembler's `_fact_records` projects facts and observations, not relations. Candidate availability observations identify a candidate and carry evidence references; the adapter requires a resource as well. Availability of a candidate does not itself establish correction of a particular finding, or compatibility with a dependency context.

Smallest proposed versioned extension:

1. Define provenance-backed relations for finding to affected component/instance and candidate to corrected finding. Keep candidate identity, fixed version, candidate availability, and candidate compatibility separate. Use candidate/resource availability observations only with an explicit positive value, matching identity, and registered provenance; do not infer availability from a fixed version.
2. Define a verified candidate-to-dependency-context compatibility result. A raw dependency constraint is an input, not a compatibility result.
3. Define prior-artifact-to-affected-component/instance provenance, including the relevant temporal and vulnerability status evidence. A digest is an artifact identity/integrity value, not proof of prior use or safety.
4. Define derived-image-to-base-image lineage with tag, digest, and time context sufficient for the original research mode. Reference and digest alone identify an image; they do not prove its lineage or whether a base is patched.
5. Add explicit relation verification and attempt scoping, then validate endpoint kinds, nonempty registered evidence references, provenance authority and verification; expose relations separately from facts and observations in the assembler; preserve IDs and provenance; update profile consumers. In v1, relation `status` is optional, and relations have no `verification` or `origin_attempt_id`; an evidence reference or `OBSERVED` status does not itself mean verified. Add positive and negative validated fixtures covering unrelated or ambiguous subjects, two instances, missing/dangling refs, conflicting evidence, and wrong candidate or context.

The v1 predicate list and contract are frozen; introduce an explicitly versioned extension or new contract and retain a backward-compatible reader. Its exact version and relation representation require a project decision. Some acquisition code retains raw Dockerfile lineage records and Java compatibility metadata, but their presence is not verified candidate-specific compatibility or chronological image lineage in the assembled bundle.

## Replay

`summary.json` and per-profile directories contain the decisions, evidence references, missing requirements and prompt status. Every profile received the same original Bundle and `{}` controls; before and after source SHA-256 are recorded in `summary.json` and match. No prompt was generated: none of the decisions selected an executable mechanism. An empty `missing_requirements` array reports the current code output; it does not prove the evidence is sufficient.

FOB's `UNSUPPORTED_MECHANISM` still claims prior artifact evidence from unbound digest/location; Death's `MULTIPLE_ALTERNATIVES` still relies on unproven lineage; Ponta's statement that correction candidates exist is not independently established. These outputs remain affected by the confirmed defects and must not be treated as validated applicability. Self-Patch's fixed-version/availability defect also remains open for other inputs.

No decision logic or contract was changed in this audit: hard-coding negative outcomes would close all positive cases, and the requested versioned contract proposal is not proof of a relationship. `./.venv/bin/python -m unittest discover -s standalone_patch_assist/tests` ran 172 tests, with four expected failures corresponding to the four unresolved defects. No research definitions or historical artifacts were edited.
