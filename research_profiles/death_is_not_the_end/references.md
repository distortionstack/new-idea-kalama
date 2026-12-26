# Death Is Not the End — poster-only provenance

Current status: reference only. Death is excluded from active profile selection and pilot comparison; strategy definitions and decision code are retained for future review.

Source: official IEEE S&P 2026 poster, https://www.ieee-security.org/TC/SP2026/downloads/posters/sp2026posters-final102.pdf, p. 1 §2 (PAPER_DEFINED modes and EOL events); p. 2 §3 frequencies do not define selection weights (PAPER_DERIVED).

Extraction: research/research_profiles_rd01/death_is_not_the_end/definitions.json; accepted limitations: research/research_profiles_rd01/sa_revision_20261220/report.md and rd04_implementation.md.

Full IEEE paper was unavailable during RD01 extraction. Full-paper rules remain UNRESOLVED; this poster-only profile makes no full-paper algorithm claim. DINE-MODE-01 requires verified image lineage and fix evidence. EXPLICIT_UPDATE may select only when evidence supports a FROM/base-tag migration and compatible base-image change. IMPLICIT_UPDATE may select only with verified same-tag upstream fix propagation, target image identity, and original Dockerfile/build-command context; its prompt requires rebuild and after-scan validation while prohibiting a FROM change or independent downstream patch. OVERWRITE remains unsupported because no approved overwrite response/validation contract exists. EOL labels and published frequencies are not selectors. Controls cannot supply missing evidence.
