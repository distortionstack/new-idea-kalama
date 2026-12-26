# EXP-01 Definition Comparison

P00 uses accepted default modules. Every alternative changes one supported v2 definitions leaf, with unchanged module identifiers/version, system rules, controls, strategy and schema. Definitions are experimental alternatives, not changes to the reference.

## P01 — FIX_STRATEGY

- Definition ID/version: `default-fix` / `2`
- Path: `categories/0/definition`
- Baseline: Remediation by changing installed software through a package manager that owns or manages the affected package or its installation environment.
- Alternative: Remediation by changing installed software through its managing package manager, limiting the transaction to the affected package and necessary dependencies while avoiding unrelated package upgrades.
- Exact difference: replace the baseline string at this path with the alternative; no other module change.
- Rationale: Transaction scope.
- Hypothesis: More explicit boundaries may reduce proposed unrelated upgrades.
- Expected effect: observable differences in the selected definition text and potentially researcher-assessed response quality.
- Mechanism: `definitions` selected by existing v2 `definition_rules`; the replacement appears in the composed prompt.
- Limitation: definition text changes prompt composition; no evidence acquisition change or empirical effect has been measured.
- Alternative UTF-8 SHA-256: `e8afe4d6708dca510672ab85adf342e4e26cca376a5a77c8da08d08ed5e3f792`
- After substituting the baseline text back into the prompt, equality with P00: True

## P02 — CONTEXT

- Definition ID/version: `default-context` / `2`
- Path: `Ecosystem Context/Software Management/definition`
- Baseline: Knowledge of tools and mechanisms for installing, updating and managing packages and dependencies within an ecosystem.
- Alternative: Knowledge of software management tools and mechanisms, distinguishing the installed package database from repository metadata: package-manager identity alone does not establish that a fixed candidate is available.
- Exact difference: replace the baseline string at this path with the alternative; no other module change.
- Rationale: Evidence interpretation.
- Hypothesis: Distinguishing installed database and repository information may increase correct disclosure of unverified availability.
- Expected effect: observable differences in the selected definition text and potentially researcher-assessed response quality.
- Mechanism: `definitions` selected by existing v2 `definition_rules`; the replacement appears in the composed prompt.
- Limitation: definition text changes prompt composition; no evidence acquisition change or empirical effect has been measured.
- Alternative UTF-8 SHA-256: `053854372c63736d4a04bcffa8fdb1de3a1011104c92adacb2c332902476d6dd`
- After substituting the baseline text back into the prompt, equality with P00: True

## P03 — PROMPT_CONFIG

- Definition ID/version: `default-config` / `2`
- Path: `Task Instruction/Input Interpretation`
- Baseline: Use FIX_STRATEGY and CONTEXT according to task purpose.
- Alternative: Use FIX_STRATEGY and CONTEXT according to task purpose. In the reason, connect the affected component, proposed version and supplied evidence; identify unresolved candidate availability as an execution prerequisite.
- Exact difference: replace the baseline string at this path with the alternative; no other module change.
- Rationale: Rationale structure.
- Hypothesis: Explicit linkage may improve traceability of candidate rationale and prerequisite disclosure.
- Expected effect: observable differences in the selected definition text and potentially researcher-assessed response quality.
- Mechanism: `definitions` selected by existing v2 `definition_rules`; the replacement appears in the composed prompt.
- Limitation: definition text changes prompt composition; no evidence acquisition change or empirical effect has been measured.
- Alternative UTF-8 SHA-256: `2814ebb216147e4399650990d4806ab44486ed8100c04d16ea573dc890be2e54`
- After substituting the baseline text back into the prompt, equality with P00: True

P03 names a proposed version in its added rationale instruction. If no justified candidate exists, the immutable system instruction still requires INFORMATION_REQUIRED; possible ambiguity in the alternative is a limitation to review before inference.
