# Research Profile Applicability Audit

ขอบเขต: read-only audit จาก Research Definitions, Mapping, Decision Rules, regression tests และ Fresh Replay ของ `CVE-2021-2163`. ไม่มี Source Code หรือ Decision Rule ถูกแก้

## Legend

- `ACTIVE-CONDITIONAL` = มี active mapping และเลือกได้เมื่อ evidence gates ครบ
- `APPLICABILITY-ONLY` = นิยาม/กฎกล่าวถึงกลไก แต่ยังไม่มี executable mapping ใน pipeline ปัจจุบัน
- `—` = ไม่ใช่ active route ของ profile นี้ใน implementation ปัจจุบัน

## Applicability Matrix

| Profile | OS Package | Dependency | Artifact | Base Image |
|---|---|---|---|---|
| VIPER | `ACTIVE-CONDITIONAL` → `PACKAGE_CHANGE` | `ACTIVE-CONDITIONAL` → `DEPENDENCY_CHANGE` | `ACTIVE-CONDITIONAL` → `ARTIFACT_REPLACEMENT` | `ACTIVE-CONDITIONAL` → `BASE_IMAGE_CHANGE` |
| Self-Patch | `ACTIVE-CONDITIONAL` → `TARGETED_OS_PACKAGE`/`PACKAGE_CHANGE` | `APPLICABILITY-ONLY` (pip/source/whole-upgrade execution gap) | `APPLICABILITY-ONLY` (source-build/install evidence; no active artifact mapping) | `—` |
| FOB | `ACTIVE-CONDITIONAL` (`FOB-01/03/31`) → `PACKAGE_CHANGE` | `ACTIVE-CONDITIONAL` (`FOB-01/02/03/04/31`) → `DEPENDENCY_CHANGE` | `APPLICABILITY-ONLY` (artifact routes lack active executable mapping) | `APPLICABILITY-ONLY` (lineage/base rebuild is proposed, not active mapping) |
| Ponta | `—` | `ACTIVE-CONDITIONAL` → `UPDATE_SUITABILITY`/`DEPENDENCY_CHANGE` | `—` | `—` |
| Death Is Not the End | `—` (package evidence may support OVERWRITE context, not an OS-package route) | `—` | `APPLICABILITY-ONLY` via OVERWRITE context; no artifact execution mapping | `ACTIVE-CONDITIONAL` → `EXPLICIT_UPDATE`/`BASE_IMAGE_CHANGE` |

## Evidence basis

- VIPER exposes all four validated mechanisms in `research_profiles/viper/mapping.json:4-10`; decision gates are in `research_profiles/viper/decision.py:167-240`. Positive regression coverage for all four routes is in `standalone_patch_assist/tests/test_profile_pipeline.py:88-101`.
- Self-Patch defines package, pip, and source procedures in `research_profiles/self_patch/definitions.json:30-45`; only `TARGETED_OS_PACKAGE → PACKAGE_CHANGE` is active in `research_profiles/self_patch/mapping.json:4-10`. Its conditional gates are `research_profiles/self_patch/definitions.json:48-76`; verified package positive/negative tests are `standalone_patch_assist/tests/test_profile_self_patch.py:52-69`.
- FOB's active mapping is limited to `FOB-01..04` and `FOB-31` in `research_profiles/fixing_outside_the_box/mapping.json:4-50`. Decision branches for package/dependency and unsupported artifact/build routes are in `research_profiles/fixing_outside_the_box/decision.py:115-244`; package selection and binding negatives are covered by `standalone_patch_assist/tests/test_profile_pipeline.py:331-356` and `standalone_patch_assist/tests/test_profile_fob.py:45-82`.
- Ponta's remediation unit is a direct/transitive OSS dependency (`research_profiles/ponta/definitions.json:10-29`). Its only active mapping is `UPDATE_SUITABILITY → DEPENDENCY_CHANGE`, requiring a unique correction/compatibility candidate plus manifest/source control (`research_profiles/ponta/mapping.json:4-16`, `research_profiles/ponta/decision.py:80-120`). Negative compatibility and wrong-context tests are in `standalone_patch_assist/tests/test_profile_ponta.py:52-95`.
- Death Is Not the End is explicitly an inherited-CVE image-lineage profile (`research_profiles/death_is_not_the_end/definitions.json:10-28`). Only `EXPLICIT_UPDATE → BASE_IMAGE_CHANGE` is active; implicit/overwrite remain capability gaps (`research_profiles/death_is_not_the_end/mapping.json:4-47`). Verified lineage positive and mutation-negative tests are in `standalone_patch_assist/tests/test_profile_death.py:15-74`; image identity alone is rejected at `:76-80`.

## Fresh Replay interpretation

The same evidence bundle produced:

- VIPER: `CONTROL_CONFLICT` because the requested `PACKAGE_CHANGE` route is not applicable to the `dpkg` manager under VIPER's `_OS_MANAGERS` (`research_profiles/viper/decision.py:21`, `:176-182`, `:249-254`). This is a definition/rule limitation, not missing Host Authority evidence.
- Self-Patch: `SELECTED / PACKAGE_CHANGE` via `SELF-OS-01`.
- FOB: `SELECTED / PACKAGE_CHANGE` via `FOB-31`.
- Ponta: `UNSUPPORTED_MECHANISM`; correction and compatibility are verified, but `dependency manifest/source control evidence` is absent (`research_profiles/ponta/decision.py:92-120`).
- Death Is Not the End: `INSUFFICIENT_EVIDENCE`; `IMPLICIT_UPDATE` needs verified same-tag patched-base lineage and original rebuild context (`research_profiles/death_is_not_the_end/decision.py:129-148`). Image identity/digest alone is explicitly insufficient.

## Audit conclusion

The profiles are not intended to be total classifiers over all four mechanism columns. VIPER is the broad mechanism baseline. Self-Patch is strongest for targeted package remediation; FOB has several research tactics but only a small active executable subset; Ponta is dependency-candidate assessment; Death is an image-lineage study. The 2/5 prompt result is therefore consistent with the current definitions and active mappings. No Composer change is indicated by this audit.

Profile tests: `50 passed, 10 subtests passed`.
