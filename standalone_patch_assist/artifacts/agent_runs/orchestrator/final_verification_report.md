# Final Verification — Evidence → Decision → Final Prompt

## OpenCode processes

- `opencode models` confirmed available free models.
- Agent B real replay with `opencode run --pure --model opencode/flint-v1.1-free "...fresh replay..."`: the process was stopped with exit `130` after creating the fresh artifacts; the model loop became stuck on a denied harmless command. The artifacts were preserved.
- Agent B report finalizer with `opencode run --pure --model opencode/flint-v1.1-free "...finalize report from final_replay only..."`: exit `0`; wrote [REPORT.md](/home/distorion/kalama-labs-area/new-idea-kalama/standalone_patch_assist/artifacts/agent_runs/integration_tester/final_replay/REPORT.md).
- Agent A was **not called**: the replay exposed missing evidence/integration, not a newly reproducible source defect that can be fixed without fabricating relations or changing Decision Rules.
- Orchestrator validation recheck: `./.venv/bin/python -m standalone_patch_assist.cli validate --bundle standalone_patch_assist/artifacts/agent_runs/integration_tester/final_replay/collection/evidence_bundle.json --output standalone_patch_assist/artifacts/agent_runs/integration_tester/final_replay/validation_orchestrator.json` — exit `0`.

The first attempt using `deepseek-v4.1-flash-free` hit OpenCode's `Free usage limit reached` before replay execution; it produced no artifacts and was not used as evidence.

## Fresh artifacts

All artifacts are new and isolated under [final_replay](/home/distorion/kalama-labs-area/new-idea-kalama/standalone_patch_assist/artifacts/agent_runs/integration_tester/final_replay/):

- Bundle: `collection/evidence_bundle.json`
- Validation: `validation.json`
- Profile outputs: `profiles/{viper,self_patch,fixing_outside_the_box,ponta,death_is_not_the_end}/`
- Bundle ID: `f950052a-c6ce-444f-9f26-d876d8c0b92b`
- Contract: `1.0.0`, `valid: true`, `issue_count: 0`

No Historical Bundle or Replay was used to produce this set.

## Fresh collection result

- `collection_status`: `PARTIAL`
- Observations: `23` top-level
- Provider results: `4` (`trivy-import` and `trivy-image-binding` collected; `component-identity` collected; `package-context` partial)
- Acquisitions: `2` succeeded (local `dpkg/status` and caller-supplied Trivy report)
- Candidates: `2` (installed and fixed-version identities)
- Relations: `0`
- Facts: `0`
- Warnings: `8`
- Errors: `0`

Blocking warnings are `package context is missing repository`, `no allowlisted candidate metadata source was configured`, and no provider-compatible records for `candidate-availability`/advisory/dependency tasks. The fixed version therefore remains an identity/observation input, not verified availability.

## Authority and binding

- Bundle-level identity, provenance, digest, source/acquisition/snapshot/content linkage and Contract v1 validation: passed with zero issues.
- The prior D3 exception (`component purl conflicts for field: ecosystem`) did not recur in this fresh collection.
- Candidate records still use ecosystem `deb` while component subject/observations use canonical `debian`; this is an alias representation difference, not a validator conflict in this run. Because no relation was produced, candidate binding was not promoted to Verified.
- No `finding.affects`, `candidate.corrects`, or `candidate.compatible` relation passed Host Authority. The result is zero Verified Relations, not three.

## Fresh profile decisions

| Profile | Fresh decision | Prompt |
|---|---|---|
| VIPER | `CONTROL_CONFLICT` | none |
| Self-Patch | `CONTROL_CONFLICT` | none |
| Fixing Outside the Box | `INSUFFICIENT_EVIDENCE` | none |
| Ponta | `INSUFFICIENT_EVIDENCE` | none |
| Death Is Not the End | `CONTROL_CONFLICT` | none |

Generation readiness was `null` for all five profiles and Final Prompt count was **0**. Therefore the required `Self-Patch = SELECTED / PACKAGE_CHANGE` condition was not met in this fresh replay.

## Tests

The latest implementation regression suites remain green from the prior verification: patch-assist `193 tests OK`; evidence collector `169 tests OK` with sandbox-related skips. This fresh replay itself passed Contract validation but did not reach relation/authority verification or prompt readiness.

## Final status

**FAIL — PIPELINE PHASE NOT COMPLETE.**

Blocking defects/gaps reproduced by the fresh run:

1. Automatic candidate acquisition has no allowlisted repository metadata, leaving `package-context` partial.
2. The current CLI collection path emits no Relation Producer output (`relations=[]`, `facts=[]`), so Authority/Resolver cannot verify the three required predicates.
3. The supplied real controls yield `CONTROL_CONFLICT` for Self-Patch, so no `SELECTED` decision or READY prompt is produced.

D4 (unverified Maven namespacing) and D5 (VIPER `dpkg` Decision Rule limitation) were not exercised by this OS-package replay and are not treated as pilot blockers.
