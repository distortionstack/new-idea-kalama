# Zero-Shot replay after input limit increase

Run: `zero-shot-limit-raised-20261223T190800Z`. Existing target-bound EvidenceBundles reused; no scans, OpenCode calls, or patch attempts.

The configured `evidence_bundle_max_bytes` is now 262,144 bytes. All ten Bundles (120,240–139,385 canonical JSON bytes) passed the size check and produced a Zero-Shot prompt in `INFORMATION_REQUIRED` mode. None is READY because no Bundle contains `source.path`, which the profile requires as code context and vulnerability location.

| Case | Bundle bytes | Result | Missing | Prompt |
|---|---:|---|---|---|
| ENV-01 | 139385 | INFORMATION_REQUIRED | code context and vulnerability location | `research/ROUND-01/pilot-10/ENV-01/zero-shot-limit-raised-20261223T190800Z/profiles/zero_shot_vulnerability_repair/final_prompt.txt` |
| ENV-03 | 132345 | INFORMATION_REQUIRED | code context and vulnerability location | `research/ROUND-01/pilot-10/ENV-03/zero-shot-limit-raised-20261223T190800Z/profiles/zero_shot_vulnerability_repair/final_prompt.txt` |
| ENV-04 | 134727 | INFORMATION_REQUIRED | code context and vulnerability location | `research/ROUND-01/pilot-10/ENV-04/zero-shot-limit-raised-20261223T190800Z/profiles/zero_shot_vulnerability_repair/final_prompt.txt` |
| ENV-07 | 136743 | INFORMATION_REQUIRED | code context and vulnerability location | `research/ROUND-01/pilot-10/ENV-07/zero-shot-limit-raised-20261223T190800Z/profiles/zero_shot_vulnerability_repair/final_prompt.txt` |
| ENV-08 | 132243 | INFORMATION_REQUIRED | code context and vulnerability location | `research/ROUND-01/pilot-10/ENV-08/zero-shot-limit-raised-20261223T190800Z/profiles/zero_shot_vulnerability_repair/final_prompt.txt` |
| ENV-11 | 136827 | INFORMATION_REQUIRED | code context and vulnerability location | `research/ROUND-01/pilot-10/ENV-11/zero-shot-limit-raised-20261223T190800Z/profiles/zero_shot_vulnerability_repair/final_prompt.txt` |
| ENV-13 | 134282 | INFORMATION_REQUIRED | code context and vulnerability location | `research/ROUND-01/pilot-10/ENV-13/zero-shot-limit-raised-20261223T190800Z/profiles/zero_shot_vulnerability_repair/final_prompt.txt` |
| ENV-18 | 136194 | INFORMATION_REQUIRED | code context and vulnerability location | `research/ROUND-01/pilot-10/ENV-18/zero-shot-limit-raised-20261223T190800Z/profiles/zero_shot_vulnerability_repair/final_prompt.txt` |
| ENV-23 | 136194 | INFORMATION_REQUIRED | code context and vulnerability location | `research/ROUND-01/pilot-10/ENV-23/zero-shot-limit-raised-20261223T190800Z/profiles/zero_shot_vulnerability_repair/final_prompt.txt` |
| ENV-27 | 120240 | INFORMATION_REQUIRED | code context and vulnerability location | `research/ROUND-01/pilot-10/ENV-27/zero-shot-limit-raised-20261223T190800Z/profiles/zero_shot_vulnerability_repair/final_prompt.txt` |

The size-limit change fixed the input rejection. It did not create source-code evidence or change the Zero-Shot readiness gate.
