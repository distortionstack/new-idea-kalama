# Ponta offline profile

Current status: reference only. Ponta is excluded from active profile selection and pilot comparison; the historical limited rule and decision tests remain for reference.

Source extraction: `research/research_profiles_rd01/ponta/definitions.json`.
Approved scope: `research/research_profiles_rd01/sa_revision_20261220/rd04_implementation.md:35`.
Source assessment: `research/research_profiles_rd01/sa_revision_20261220/report.md:25`, `:39`, `:43`, `:72`.
Contract: `research/research_profiles_rd01/sa_revision_20261220/interface.md`.

Paper: Detection, assessment and mitigation of vulnerabilities in open source dependencies,
Empirical Software Engineering 25 (2020), 3175–3215,
https://link.springer.com/content/pdf/10.1007/s10664-020-09830-x.pdf

PAPER_DEFINED: five code-status criteria (§2.2), reachability (§§2.3–2.5),
CS/DE/RBS/OBS developer comparison (§3). PAPER_DERIVED: candidate-review scope.
VIPER_EXTENSION: proposed manifest update through DEPENDENCY_CHANGE.
UNRESOLVED: candidate ranking, thresholds, tie breaks and deterministic selector.

RD-05 activates PONTA-CANDIDATE-01 as a limited VIPER_EXTENSION rule: a single candidate with verified correction evidence, verified compatibility evidence and dependency/source control may select DEPENDENCY_CHANGE. Multiple eligible candidates remain MULTIPLE_ALTERNATIVES with no ranking or tie-break; missing evidence remains explicit. No AST, suitability score, ranking weight, construct-reachability finding or network-reachability inference is invented. Caller strategy controls cannot relax these gates. No live actions occur.
