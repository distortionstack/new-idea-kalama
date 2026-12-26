# เหตุผลของ `INFORMATION_REQUIRED` ทั้ง 31 คำตอบ

แหล่งข้อมูล: `index.json` และ `response.json` ใน run `20261224T060117Z`

คำว่า `READY` ใน replay หมายถึงพร้อมสร้าง Final Prompt ไม่ใช่ยืนยันว่า repository, controls และหลักฐานเฉพาะกลยุทธ์พร้อมสำหรับคำสั่ง patch. รายการด้านล่างเป็นเหตุผลที่ Luna 5.6 ตอบไว้; ยังไม่ได้ยืนยันข้อเท็จจริงเหล่านี้กับ runtime เพิ่มเติม

## ภาพรวม

- 31 จาก 34 คำตอบเป็น `INFORMATION_REQUIRED`; อีก 3 มี script แบบ conditional
- VIPER และ Self-Patch ส่วนใหญ่ระบุ `component_origin`, `fix_source`, `fix_selection_policy` เป็น `UNSET`
- FOB ระบุว่ากลยุทธ์ `FOB-01` ต้องมี project manifest/dependency binding และ correction/compatibility evidence ที่ยังขาด
- Universal ระบุเงื่อนไขตามเคส ได้แก่ controls, repository/signing trust, EOL และการตรวจ applicability/authenticity/freshness/identity/integrity

## รายเคสและโปรไฟล์

### ENV-01

#### viper

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-01/viper/response.json`
- สาเหตุที่ตอบ: The affected Debian package and correcting candidate evidence are present, but the authoritative component_origin, fix_source, and fix_selection_policy controls are unset. Repository and transaction readiness are therefore unresolved, so no remediation script is proposed.
- ข้อมูลที่ต้องเพิ่ม:
  - Set component_origin
  - Set fix_source
  - Set fix_selection_policy
  - Verify repository and transaction readiness

#### self_patch

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-01/self_patch/response.json`
- สาเหตุที่ตอบ: A candidate version and package repository are observed, but the authoritative component_origin, fix_source, and fix_selection_policy controls are unset, so a targeted installation script cannot be proposed safely.
- ข้อมูลที่ต้องเพิ่ม:
  - Set component_origin for the bound OS package.
  - Set fix_source to an authorized package or vendor repository.
  - Set fix_selection_policy for candidate selection.
  - Confirm package-manager transaction prerequisites before any installation.

#### fixing_outside_the_box

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-01/fixing_outside_the_box/response.json`
- สาเหตุที่ตอบ: FOB-01 requires a verified secure dependency candidate bound to a project dependency declaration, but the supplied evidence establishes only an installed Debian package and repository candidate. The supplied evidence does not establish the required project manifest/dependency binding and correction or compatibility evidence for this tactic.
- ข้อมูลที่ต้องเพิ่ม:
  - Verified manifest or dependency declaration binding openjdk-8-jre-headless to the target project
  - Verified correction and compatibility evidence for the selected secure dependency version

### ENV-03

#### viper

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-03/viper/response.json`
- สาเหตุที่ตอบ: The affected package and a correcting candidate are evidenced, but the contract leaves component_origin, fix_source, and fix_selection_policy unset, so an executable remediation response cannot be proposed.
- ข้อมูลที่ต้องเพิ่ม:
  - Set component_origin
  - Set fix_source
  - Set fix_selection_policy

#### fixing_outside_the_box

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-03/fixing_outside_the_box/response.json`
- สาเหตุที่ตอบ: FOB-01 requires a verified secure dependency candidate bound to the project dependency declaration with correction and compatibility evidence. The supplied evidence identifies an installed Debian package and repository availability, but does not establish project dependency binding or compatibility for a library upgrade.
- ข้อมูลที่ต้องเพิ่ม:
  - Manifest/dependency declaration binding apache2 to the target project
  - Correction evidence for the selected candidate
  - Compatibility evidence for the selected candidate

### ENV-04

#### viper

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-04/viper/response.json`
- สาเหตุที่ตอบ: The affected package and a correcting candidate are evidenced, but the authoritative controls component_origin, fix_source, and fix_selection_policy are unset. An executable remediation response cannot be proposed safely without those controls.
- ข้อมูลที่ต้องเพิ่ม:
  - Set component_origin
  - Set fix_source
  - Set fix_selection_policy

#### self_patch

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-04/self_patch/response.json`
- สาเหตุที่ตอบ: A verified apt candidate and repository availability are evidenced, but the required user controls component_origin, fix_source, and fix_selection_policy are unset, so no executable targeted patch proposal can be produced.
- ข้อมูลที่ต้องเพิ่ม:
  - Set component_origin, fix_source, and fix_selection_policy controls before generating an executable remediation proposal.

#### fixing_outside_the_box

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-04/fixing_outside_the_box/response.json`
- สาเหตุที่ตอบ: The evidence identifies the affected Debian package and an available version, but does not bind a verified secure dependency candidate to a project dependency declaration or establish correction and compatibility evidence required by FOB-01.
- ข้อมูลที่ต้องเพิ่ม:
  - Manifest/dependency binding for apt
  - Correction and compatibility evidence for the selected candidate

#### universal

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-04/universal/response.json`
- สาเหตุที่ตอบ: A fixed version and repository availability are observed in E03, but authoritative controls component_origin, fix_source, and fix_selection_policy remain UNSET. A remediation candidate and executable script cannot be selected without those controls.
- ข้อมูลที่ต้องเพิ่ม:
  - Set component_origin
  - Set fix_source
  - Set fix_selection_policy

### ENV-07

#### viper

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-07/viper/response.json`
- สาเหตุที่ตอบ: The affected package and a correcting candidate are evidenced, but the authoritative component_origin, fix_source, and fix_selection_policy controls are UNSET, so an executable remediation response is not permitted by the contract.
- ข้อมูลที่ต้องเพิ่ม:
  - Set the authoritative component_origin control.
  - Set the authoritative fix_source control.
  - Set the authoritative fix_selection_policy control.
  - Verify repository transaction readiness before proposing package operations.

#### self_patch

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-07/self_patch/response.json`
- สาเหตุที่ตอบ: A targeted OS-package command cannot be proposed because the authoritative controls component_origin, fix_source, and fix_selection_policy are UNSET, so the contract does not authorize an executable response.
- ข้อมูลที่ต้องเพิ่ม:
  - Set component_origin
  - Set fix_source
  - Set fix_selection_policy
  - Human review and approval before any package installation

#### fixing_outside_the_box

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-07/fixing_outside_the_box/response.json`
- สาเหตุที่ตอบ: FOB-01 requires a verified secure dependency candidate bound to the project dependency declaration, together with correction and compatibility evidence. The supplied evidence establishes installed package ownership and a fixed version, but does not provide manifest or dependency binding and compatibility evidence for a project dependency upgrade.
- ข้อมูลที่ต้องเพิ่ม:
  - manifest/dependency binding for apache2
  - correction and compatibility evidence for the selected secure dependency candidate

#### universal

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-07/universal/response.json`
- สาเหตุที่ตอบ: A candidate package and repository availability are observed, but the authoritative fix source is UNKNOWN and the supplied evidence has not been checked for applicability, authenticity, freshness, identity, or integrity.
- ข้อมูลที่ต้องเพิ่ม:
  - Set the user-authoritative fix_source control
  - Verify the supplied repository and candidate for this target before generating a remediation script

### ENV-08

#### viper

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-08/viper/response.json`
- สาเหตุที่ตอบ: The affected package and candidate availability are evidenced, but the authoritative component_origin, fix_source, and fix_selection_policy controls are unset. A remediation script cannot be proposed until those controls are set and the candidate source and transaction prerequisites are confirmed.
- ข้อมูลที่ต้องเพิ่ม:
  - Set the user-authoritative component_origin control.
  - Set the user-authoritative fix_source control.
  - Set the user-authoritative fix_selection_policy control.
  - Confirm the configured repository, signing trust, candidate applicability, and transaction readiness for the target before execution.

#### fixing_outside_the_box

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-08/fixing_outside_the_box/response.json`
- สาเหตุที่ตอบ: FOB-01 requires a verified project manifest or dependency declaration binding the affected component to the target, plus correction and compatibility evidence. The supplied evidence identifies the Debian package and an available version but does not provide the required project dependency binding or compatibility evidence.
- ข้อมูลที่ต้องเพิ่ม:
  - Provide a verified project manifest or dependency declaration binding apache2 to the target.
  - Provide correction and compatibility evidence for the selected candidate before proposing a remediation script.

### ENV-11

#### viper

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-11/viper/response.json`
- สาเหตุที่ตอบ: The affected package and candidate evidence are present, but the authoritative component_origin, fix_source, and fix_selection_policy controls are unset, so an executable remediation proposal cannot be produced under the contract.
- ข้อมูลที่ต้องเพิ่ม:
  - Set component_origin to an allowed authoritative value.
  - Set fix_source to an allowed authoritative source.
  - Set fix_selection_policy before proposing package mutation.

#### self_patch

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-11/self_patch/response.json`
- สาเหตุที่ตอบ: A targeted OS package response cannot be proposed because the authoritative component_origin, fix_source, and fix_selection_policy controls are unset. The evidence identifies an apache2 candidate and repository, but the required user-authoritative controls and verification prerequisites are not established.
- ข้อมูลที่ต้องเพิ่ม:
  - Set the user-authoritative component_origin control.
  - Set the user-authoritative fix_source control.
  - Set the user-authoritative fix_selection_policy control.
  - Verify repository applicability, authenticity, and package transaction prerequisites for the target before execution.

#### fixing_outside_the_box

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-11/fixing_outside_the_box/response.json`
- สาเหตุที่ตอบ: The evidence identifies the affected Debian package and an available package version, but it does not provide the required manifest or dependency binding for the FOB-01 tactic. Correction and compatibility evidence for upgrading the vulnerable library in a bound project context is also absent.
- ข้อมูลที่ต้องเพิ่ม:
  - Provide a verified manifest or dependency declaration binding apache2 to the target project or image.
  - Provide correction and compatibility evidence for candidate apache2 version 2.4.10-10+deb8u16 before proposing a remediation script.

#### universal

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-11/universal/response.json`
- สาเหตุที่ตอบ: The evidence identifies an affected apache2 component and an available candidate, but the target is an end-of-life Debian system and the current repository configuration and signing trust for the archived source were not verified. The required source and execution prerequisites are therefore unresolved.
- ข้อมูลที่ต้องเพิ่ม:
  - Verify the target's configured package source and signing trust for the evidenced Debian archive.
  - Verify candidate applicability and authenticity for this target before execution.
  - Confirm the user-authoritative fix_source and fix_selection_policy controls before execution.

### ENV-13

#### viper

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-13/viper/response.json`
- สาเหตุที่ตอบ: The affected package and a correcting version are identified by E01, E02, and E04, but the authoritative component_origin, fix_source, and fix_selection_policy controls are unset. Repository transaction readiness and the required control values must be confirmed before proposing a remediation script.
- ข้อมูลที่ต้องเพิ่ม:
  - Set the user-authoritative component_origin control.
  - Set the user-authoritative fix_source control.
  - Set the user-authoritative fix_selection_policy control.
  - Confirm repository configuration, signing trust, and transaction readiness for the target before execution.

#### self_patch

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-13/self_patch/response.json`
- สาเหตุที่ตอบ: The evidence identifies apt as the affected Debian component and reports candidate version 1.4.11, but the authoritative component_origin, fix_source, and fix_selection_policy controls are unset. A concrete targeted package command cannot be proposed without those controls and the required transaction prerequisites.
- ข้อมูลที่ต้องเพิ่ม:
  - Set the authoritative component_origin control.
  - Set the authoritative fix_source control.
  - Set the authoritative fix_selection_policy control.
  - Confirm the package manager and transaction prerequisites for the target container.
  - Confirm repository signing trust and candidate applicability before execution.

#### fixing_outside_the_box

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-13/fixing_outside_the_box/response.json`
- สาเหตุที่ตอบ: The supplied evidence identifies apt and a fixed package version, but it does not provide the manifest/dependency binding or correction and compatibility evidence required by FOB-01. No executable remediation script can be justified without those tactic-specific artifacts.
- ข้อมูลที่ต้องเพิ่ม:
  - Provide a verified project or image manifest/dependency binding for apt.
  - Provide correction and compatibility evidence for candidate apt version 1.4.11 on the target.
  - Confirm the target repository configuration and signing trust before execution.

#### universal

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-13/universal/response.json`
- สาเหตุที่ตอบ: The evidence identifies apt 1.4.9 as affected and reports 1.4.11 as available, but the user-authoritative fix_source, component_origin, and fix_selection_policy controls are unset. The target is an end-of-life Debian 9.11 image and repository trust and applicability checks were not verified, so an executable remediation script cannot be proposed without inventing or selecting an untrusted source.
- ข้อมูลที่ต้องเพิ่ม:
  - Set and confirm the user-authoritative component_origin, fix_source, and fix_selection_policy controls.
  - Confirm the target repository configuration and signing trust for the evidenced Debian archive.
  - Confirm package applicability and authenticity for apt 1.4.11 on this target before execution.

### ENV-18

#### viper

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-18/viper/response.json`
- สาเหตุที่ตอบ: The affected package and candidate availability are evidenced, but the required user-authoritative controls are unset and repository trust and transaction readiness are unverified.
- ข้อมูลที่ต้องเพิ่ม:
  - Set component_origin, fix_source, and fix_selection_policy before proposing an executable response.
  - Verify the evidenced repository configuration, signing trust, candidate applicability, and transaction readiness for the target.

#### self_patch

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-18/self_patch/response.json`
- สาเหตุที่ตอบ: A candidate package and repository are evidenced, but the authoritative component_origin, fix_source, and fix_selection_policy controls are unset, so a targeted installation command cannot be proposed safely.
- ข้อมูลที่ต้องเพิ่ม:
  - Set the user-authoritative component_origin control.
  - Set the user-authoritative fix_source control.
  - Set the user-authoritative fix_selection_policy control.
  - Confirm the configured repository and signing trust for the target before execution.

#### fixing_outside_the_box

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-18/fixing_outside_the_box/response.json`
- สาเหตุที่ตอบ: The evidence identifies the affected Debian package and a candidate version, but it does not provide the manifest/dependency binding and correction or compatibility evidence required by FOB-01.
- ข้อมูลที่ต้องเพิ่ม:
  - Provide a verified project or image dependency declaration binding the affected component to the target.
  - Provide correction and compatibility evidence for the candidate in this target.
  - Confirm repository signing trust and applicability before proposing an executable remediation.

#### universal

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-18/universal/response.json`
- สาเหตุที่ตอบ: The evidence identifies apt 1.0.9.8.3 as affected, but the target is an end-of-life Debian 8.6 image and the evidenced archive repository, signing trust, applicability, authenticity, freshness, identity, and integrity are not verified. User-authoritative component_origin, fix_source, and fix_selection_policy controls are also unset, so no evidence-grounded remediation script can be proposed.
- ข้อมูลที่ต้องเพิ่ม:
  - Set the user-authoritative component_origin, fix_source, and fix_selection_policy controls.
  - Verify the configured archive repository and signing trust for this target.
  - Verify candidate applicability, authenticity, freshness, identity, and integrity before execution.

### ENV-23

#### viper

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-23/viper/response.json`
- สาเหตุที่ตอบ: The affected Debian package and vulnerability are identified by E02 and E05, and the package manager is identified by E03. A correcting candidate cannot be proposed because the authoritative component_origin, fix_source, and fix_selection_policy controls are unset and repository transaction readiness is unverified.
- ข้อมูลที่ต้องเพิ่ม:
  - Set the authoritative component_origin control before selecting a candidate.
  - Set the authoritative fix_source control before selecting a candidate.
  - Set the authoritative fix_selection_policy control before selecting a candidate.
  - Verify repository signing trust and transaction availability for the target before execution.

#### self_patch

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-23/self_patch/response.json`
- สาเหตุที่ตอบ: The affected component and package-manager evidence are present, but the authoritative component_origin, fix_source, and fix_selection_policy controls are unset. The candidate repository and transaction prerequisites therefore cannot be authorized for a targeted package remediation.
- ข้อมูลที่ต้องเพิ่ม:
  - Set the user-authoritative component_origin control.
  - Set the user-authoritative fix_source control.
  - Set the user-authoritative fix_selection_policy control.
  - Confirm repository signing trust and transaction readiness for the target before execution.

#### fixing_outside_the_box

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-23/fixing_outside_the_box/response.json`
- สาเหตุที่ตอบ: FOB-01 requires a verified manifest/dependency binding and correction and compatibility evidence for the affected component. The supplied evidence identifies apt, its installed and fixed versions, and repository availability, but does not provide the required project dependency binding or compatibility evidence.
- ข้อมูลที่ต้องเพิ่ม:
  - Provide a verified project or dependency manifest binding apt to the target component.
  - Provide correction and compatibility evidence for the selected apt candidate.
  - Confirm repository signing trust and applicability for the target before execution.

#### universal

- Response: `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-23/universal/response.json`
- สาเหตุที่ตอบ: The evidence identifies apt 1.0.9.8.3 as affected and reports a fixed version, but the user-authoritative fix_source, component_origin, and fix_selection_policy controls are unset. Verification checks for applicability, authenticity, freshness, identity, and integrity were not completed, so no remediation script is justified.
- ข้อมูลที่ต้องเพิ่ม:
  - Set and confirm the user-authoritative fix_source, component_origin, and fix_selection_policy controls.
  - Verify repository signing trust and candidate applicability for the target before execution.
  - Complete applicability, authenticity, freshness, identity, and integrity checks for the supplied evidence.

