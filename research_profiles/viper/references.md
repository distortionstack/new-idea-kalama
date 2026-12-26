# VIPER baseline references

- `standalone_patch_assist/prompt_configs/patch_generation/default.json`: accepted three-module prompt configuration.
- `standalone_patch_assist/assembler/core.py:129-177, 898-956`: existing strategy-specific generation readiness.
- `standalone_patch_assist/response_contracts.py:40-91, 650-778`: current response and command validation.
- `research/research_profiles_rd01/sa_revision_20261220/viper_decision_table.md`: RD-04 selection-rule review and provenance.

Rules `VIPER-PACKAGE-01`, `VIPER-DEPENDENCY-01`, `VIPER-ARTIFACT-01`, and `VIPER-BASE-01` are RD-04 `VIPER_EXTENSION` decisions. They are not historical VIPER behavior.

## Package-change boundary

`dpkg` is accepted as Debian system-package ownership/identity evidence and can
select `PACKAGE_CHANGE`. It does not prove that `apt`, repository metadata, or a
package-upgrade transaction is available. Those are execution-readiness
prerequisites recorded separately; prompt generation never authorizes package
installation or upgrade.
