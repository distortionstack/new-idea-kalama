# B01 readiness — blocked

No prompt was generated; no model evaluation is ready. Prompt size: UNKNOWN (no composed prompt). No composition manifest or classification evidence projection exists for this case. This is a candidate, not a completed test case.

## Candidate and evidence

The previously recorded collector bundle `standalone_patch_assist/artifacts/next-01/after/B01_PACKAGE_CHANGE/evidence_bundle.json` identifies image reference `cve-2017-15715-apache@sha256:8c5d67f2f7a002840492212dae707789dcd390423339fff709bfc7d7205e1632` and the scanner finding `CVE-2018-17199` for `apache2-data` version `2.4.10-10+deb8u5`. Observation `0970aeb9-1b8b-4b18-9ade-0e509ed7666b` identifies the component and vulnerability and refers to `caeade26-20ed-4257-91f4-fba47991f509`; its locator is `/Results/0/Vulnerabilities/2/VulnerabilityID`. The image reference includes a different CVE name: image identity is independent of the selected vulnerability. Scanner observations do not establish remediation success.

The bundle contains no fact registry entries and its observation predicates do not document a remediation method or execution. A package name, scanner finding, or fixed version alone cannot establish the method actually documented or observed. The associated context projection records unresolved `component.ecosystem` variants `deb` and `debian`; these must not be silently discarded. The bundle also has `target.os.name` value `8.5`; this is not sufficient to independently assert the OS name. A reviewed evidence selection must preserve relevant conflicts and missing facts. The other existing collector evidence bundles inspected under `standalone_patch_assist/artifacts` have no observation predicate containing `remediation`, `transaction`, `install.command`, or `simulation`; this search does not establish that no other relevant evidence exists.

## Baseline compatibility

`viper_definitions_reference.json` is a draft definition reference, not a composer input. `viper-taxonomy-draft-v02.json` is the selected FIX_STRATEGY taxonomy; its cardinality is provisional. `viper_baseline_modules.json` with `viper_baseline_v02.json` resolves successfully to 19 modules for `classification-response-v1`:

- `t03.task`, `t03.taxonomy`, `t03.policy`, `t03.constraints`, `t03.evidence`, `t03.output`;
- `viper.policy.evidence`, `viper.policy.mechanism`;
- `viper.ecosystem.identity`, `viper.ecosystem.management`, `viper.ecosystem.artifact_structure`;
- `viper.facts.vulnerability`, `viper.facts.component`, `viper.facts.environment`, `viper.facts.management`, `viper.facts.artifact`, `viper.facts.runtime`, `viper.facts.image`, `viper.facts.remediation`.

These are the profile's intended modules, not a claim that a prompt was generated. Registry modules not selected by the profile are `test.task`, `test.policy`, `test.context`, `test.document`, `viper.context.package`, `viper.context.dependency`, `viper.context.artifact`, and `viper.context.image`. CONTEXT is represented by general static context and projected evidence, not the entire definition reference. PROMPT_CONFIG is represented only by the selected task, policy, constraints and output modules; script-generation and remediation-execution contracts are unsupported by this classification task. The full definition reference is excluded as a composer input.

`classification-response-v1` requires `rationale`, `evidence_refs`, and `missing_evidence` and disallows extra fields. It has no dedicated `limitations` field; limitations could be expressed in `rationale`, but the frozen modules and composer do not explicitly require their identification or concise justification. Therefore the requested explicit limitations instruction is not fully supported by the frozen configuration. Do not silently edit the prompt or response schema to claim compliance.

## Projection and review blockers

`classification_projection.build_projection` validates an Evidence Collector bundle and requires a policy with `review_status` `REVIEWED`; its docstring states a reviewer verifies method status and absence of labels. It binds a documented or observed method to evidence records, and refuses omitted conflicting or unknown siblings. No non-synthetic reviewed selection policy or method binding was found in the inspected artifacts. A human must review the selected evidence, method binding and label leakage; the agent must not assert human review. `prompt_composition.compose_classification` additionally verifies expected taxonomy and projection hashes; its docstring requires independently reviewed hashes for any context snapshots and says a hash is not proof of review. No reviewed projection exists for the candidate. No projection was fabricated and no hashes were presented as independently reviewed.

To proceed, identify actual source evidence documenting the method for one target component, obtain the required human evidence and method review and independently reviewed snapshot hashes if snapshots are used, and resolve how to require limitations within the frozen task contract. Successful composition alone would not prove the definitions correct. No LLM, scan, exploit or remediation was run.
