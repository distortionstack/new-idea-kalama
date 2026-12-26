# การทำงานจาก EvidenceBundle ถึง Final Prompt

## Flow จริง

```text
CLI profile-generate
  → โหลดและ validate EvidenceBundle
  → เรียก Decision Rule ของ Profile ที่ระบุ พร้อม Host Authority
  → ตรวจ decision, evidence refs และ mapping ไป execution mechanism
  → ถ้า SELECTED: ตั้ง Composer strategy เป็น execution mechanism
  → โหลด Prompt Modules กลาง แล้วเติม SYSTEM RESEARCH DECISION
  → Assembler ประเมิน Prompt Readiness จาก EvidenceBundle
  → Composer สร้าง prompt + response schema
  → เขียน final_prompt.txt และ manifest/sidecars
```

## ส่วนข้อความมาจากไหน

1. **Prompt Modules กลาง** — `standalone_patch_assist/prompt_configs/patch_generation/default.json` มี FIX_STRATEGY, CONTEXT และ PROMPT_CONFIG ข้อความร่วม เช่น response contract, evidence boundary, output format และคำอธิบาย `PACKAGE_CHANGE` มาจาก modules/config เหล่านี้กับ Composer
2. **Evidence context** — Assembler อ่าน EvidenceBundle และจัดข้อมูล CVE, component, version, OS, package/candidate, provenance และ refs ลง `patch_prompt_input.json`; readiness ใช้ required fields ของ execution strategy ที่ `standalone_patch_assist/assembler/core.py:132-177`
3. **Profile decision binding** — `standalone_patch_assist/profile_pipeline.py:36-56` เติม JSON บรรทัด `SYSTEM RESEARCH DECISION` ลง FIX_STRATEGY module โดยใส่ profile/version, research strategy, execution mechanism, reason, rule IDs และ evidence refs
4. **Final assembly** — เมื่อ decision เป็น SELECTED และ mapping อนุญาต (`profile_pipeline.py:111-127`) ระบบเรียก existing Composer; CLI สร้าง Host Authority ก่อนส่งเข้า pipeline (`standalone_patch_assist/cli.py:217-234`)

## ทำไม VIPER / Self-Patch / FOB คล้ายกัน

ทั้งสามเลือก execution mechanism `PACKAGE_CHANGE` และใช้ EvidenceBundle, Composer config, modules และ response contract ชุดเดียวกัน ดังนั้นเนื้อหาคำสั่งกลางและ evidence projection ส่วนใหญ่เหมือนกัน

`patch_prompt_input.json` ของ Self-Patch และ FOB ใน CASE-01 เหมือนกัน byte-for-byte ส่วน `final_prompt.txt` ต่างกันที่ trusted decision binding เป็นหลัก:

- Self-Patch: `TARGETED_OS_PACKAGE`, `SELF-OS-01` และ evidence refs ของ Self-Patch
- FOB: `FOB-31` และ evidence refs ของ FOB
- VIPER: `PACKAGE_CHANGE`, `VIPER-PACKAGE-01` และข้อจำกัด `dpkg` ที่ยังไม่ยืนยัน apt/repository/transaction readiness

ความต่างที่ยืนยันได้จึงเป็น Profile decision metadata/binding ไม่ใช่การเปลี่ยนชุดคำสั่ง Composer ตามนิยามเฉพาะของแต่ละ research profile. สรุป hash/path ปัจจุบันอยู่ใน `runs.json`; artifacts อยู่ใต้ `artifacts/research_profile_pilot_revalidation/case01_replay/`.

## ตำแหน่งโค้ดหลัก

- CLI และ Host Authority: `standalone_patch_assist/cli.py:217-234`
- เลือก selector, ตรวจ bundle/decision/mapping: `standalone_patch_assist/profile_pipeline.py:59-127`
- Profile identity ที่ฝังเข้า module: `standalone_patch_assist/profile_pipeline.py:36-56`
- Final prompt + sidecar writes: `standalone_patch_assist/profile_pipeline.py:154-173`
- Shared source text: `standalone_patch_assist/prompt_configs/patch_generation/default.json`
- Strategy readiness fields: `standalone_patch_assist/assembler/core.py:132-177`
- Composer response contract and prompt assembly: `standalone_patch_assist/composer.py`

## ภาคผนวก: Input ที่ต้องเตรียมเพื่อสร้าง Prompt (ตรวจ source และ artifact แบบ read-only)

ขอบเขต: ข้อสรุปนี้อ้างอิง implementation ใน `standalone_patch_assist/` และตัวอย่างจาก `artifacts/research_profile_completion_56/real_replay/viper/` รวมถึง prompt ใน `artifacts/pilot10_env04_20261223T050815Z/profiles_with_package_db/`. ไฟล์ `final_prompt.txt` เป็น output ของ generator; การมีไฟล์นี้อย่างเดียวไม่ยืนยันว่า LLM ได้รับหรือประมวลผลแล้ว (`standalone_patch_assist/pipeline.py:282-315`). สำหรับรอบที่บันทึกการส่งจริง ให้ดู `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/ENV-01/viper/input_prompt.txt` แยกจาก output ของ generator.

### 1. Schema ที่ทางเข้าและ boundary

`profile-generate` อ่าน JSON ของ `EvidenceBundle`, `controls` และ `PromptConfig` (optional), รับชื่อ profile, สร้าง Host Authority แล้วเรียก `compose_profiled_bundle` (`standalone_patch_assist/cli.py:227-243`). `generate` รับ bundle, strategy, controls, config และ modules optional (`cli.py:262-274`). `compose_validated_bundle` ตรวจ bundle ก่อนเรียก Composer (`standalone_patch_assist/pipeline.py:80-125`). Bundle จริงมี top-level `request`, `identities`, `fact_registry`, `observations`, `evidence_references`, `sources`, `acquisitions`, `snapshots`, `contents`, `provider_results`, `tasks`, `attempts`, `warnings`, `errors`, `collection_status`, `bundle_digest` ฯลฯ (`artifacts/research_profile_completion_56/real_replay/viper/evidence_bundle.json:1`). Contract ทั้งหมดถูกตรวจโดย `standalone_evidence_collector.validation.validate_bundle` ไม่ใช่การรับเฉพาะ field ที่ปรากฏใน prompt (`pipeline.py:80-94`).

`PatchPromptComposer.compose(evidence_bundle, config, controls, *, modules, research_profile_module, profile_id, research_strategy_id)` คือ API ที่ประกอบ prompt (`standalone_patch_assist/composer.py:778`). `PatchInputAssembler.assemble` อ่าน `fact_registry.facts`, `observations`, references, provenance และ identities แล้วสร้าง view 14 กลุ่ม (`standalone_patch_assist/assembler/core.py:152-244`). `_contract_input` แปลงเป็น `kalama.patch-prompt-input/v1` ที่มี `input_id`, `assembled_at`, `target_subject`, `collected_facts` 14 กลุ่ม, `user_controls`, `inferred_information`, `prompt_configuration` (`composer.py:548-671`). แต่ละกลุ่มมี `status`, `subject_identities`, `data`, `facts`, `provenance`, `verification`, `conflicts`, `missing` (`composer.py:566-598`). นี่คือ intermediate contract ไม่ใช่ไฟล์ input ที่ผู้วิจัยต้องสร้างเอง.

ตัวอย่างจริง ENV-01: `bundle_id=0b9c6a63-e8bf-4660-82c1-9e50fa09276c`, target `vulhub/tomcat:8.5.19`, scope `CVE-2021-2163`; Bundle นี้มี 29 observations, 5 evidence references และไม่มี `fact_registry.facts` (`.../viper/evidence_bundle.json`). Observation `component.name` ให้ `openjdk-8-jre-headless`, `package.installed_version` ให้ `8u141-b15-1~deb9u1`, `package.manager` ให้ `dpkg`. Intermediate `patch_prompt_input.json` สรุป `component.purl=pkg:deb/debian/openjdk-8-jre-headless@8u141-b15-1~deb9u1?arch=amd64&distro=debian-9.1`, `vulnerability.fixed_versions=["8u292-b10-0+deb9u1"]`; `component_origin`, `fix_source`, `fix_selection_policy` เป็น `UNSET`/`UNKNOWN` (`.../viper/patch_prompt_input.json`).

### 2. Provenance และการแยกข้อมูลสามชั้น

| ชั้น | ข้อมูลและแหล่ง | การใช้ |
| --- | --- | --- |
| ต้องใช้สร้าง prompt | Bundle จาก collector; ใน ENV-01 `request.scanner.scanner_id=trivy`, task providers ได้แก่ `trivy-import`, `trivy-image-binding`, `component-identity`, `candidate-availability`, `package-context` (`.../viper/evidence_bundle.json`, `request.task_definitions`). ผู้วิจัย/CLI เลือก profile, strategy, config, controls; ENV-01 `controls.json` กำหนด `fix_strategy=PACKAGE_CHANGE`. Profile definitions, generation config และ decision code อยู่ใน `research_profiles/<profile>/` (`profile_pipeline.py:55-57,120-127`). | validation, route, readiness และประกอบข้อความ |
| LLM ได้รับจริง | `final_prompt.txt` ประกอบ instructions, profile definition/binding, selected bounded context และ response schema (`composer.py:1193-1261`); Zero-Shot ได้ JSON ของ Bundle ทั้งก้อน (`profile_pipeline.py:81-110`). ตัวอย่างการส่งจริงมี `.../recording/opencode_responses/20261224T060117Z/ENV-01/viper/input_prompt.txt`. | ข้อความ prompt ที่บันทึกไว้; อย่าเหมารวม sidecar ทุกไฟล์เป็น model-visible |
| ใช้ตรวจ/ประกอบผลภายหลัง | `decision_result.json`, `decision_manifest.json`, `readiness.json`, `evidence_coverage.json`, `patch_prompt_input.json`, `response_schema.json`, `module_manifest.json`, `generation_config.json` ที่ writer แยกเขียน (`profile_pipeline.py:214-233`, `pipeline.py:282-315`); `response.txt` และผล patch/validation อยู่ downstream. | audit, reproducibility, response validation; ไม่ได้ถูกใส่ทั้งไฟล์ใน prompt ของ Composer |

`request.scope`, limits และ task definitions ใน Bundle มาจาก collection request; provider records และ provenance มาจากเครื่องมือ collection; `controls` เป็น authority จากผู้ใช้/ผู้วิจัย ไม่ได้อนุมานจาก Trivy (`composer.py:827-840,629-641`). `fixed_version` เป็นข้อเท็จจริงจาก scanner/หลักฐาน candidate ตาม provenance ของ Bundle; ไม่เท่ากับ developer patch oracle. ต้องตรวจ `sources`/`evidence_references` ของ Bundle ก่อนอ้างแหล่งเฉพาะ observation.

### 3. Required, optional และ context selection

ต้องมี Bundle ที่ validate ผ่าน และ strategy/profile ที่รองรับ (`pipeline.py:80-125`, `profile_pipeline.py:53-69`). สำหรับ profile ปกติ decision ต้อง `SELECTED` หรือ route ที่อนุญาต, มี strategy, rule IDs, evidence refs ที่อยู่ใน Bundle และ strategy definition พร้อม (`profile_pipeline.py:131-183`). เกณฑ์ evidence ที่ **ต้องมีเพื่อ mode `PATCH_GENERATION`** มาจาก `generation.json` ของ profile หรือ `strategy_contracts.json` ของ strategy; ขาดแล้ว composer ยังสร้าง prompt แบบ `INFORMATION_REQUIRED` ได้ (`composer.py:841-887,938-949`). Universal ต้องมี required controls ของ contract (`composer.py:870-884`). Optional gaps ถูกระบุในคำสั่ง แต่ไม่ block generation (`composer.py:1157-1173`). ใน ENV-01 แม้ control สามตัว unset, `readiness.json` ยังระบุ `mode=PATCH_GENERATION`, `ready=true`; นี่ไม่ใช่การยืนยัน transaction หรือการอนุญาต execute.

Selector ของ profile อ่าน Bundle/controls ผ่าน `research_profiles.<profile>.decision.decide`; decision binding ใส่ `reason`, `applied_rule_ids`, `evidence_references` ลง prompt (`profile_pipeline.py:120-180`, `composer.py:62-69`). Composer เลือก template จาก strategy (`composer.py:938-950`, `templates/library.py:14-32`); formatter ใช้ strategy, objective และ essential fields เพื่อเลือก facts/observations, ทำรายการ omitted ที่ไม่เกี่ยวข้อง (`formatting/formatter.py:523-542,728-765`). Facts ในกลุ่มถูกจำกัดเหลือ 4 เมื่อ readiness ไม่พร้อม (`composer.py:952-959`); formatter จำกัดจำนวนและขนาดโดย `FormattingLimits` (`composer.py:1137`). ดังนั้น Bundle ทั้งก้อนจำเป็นต่อ validation/provenance แต่ Composer ไม่ส่งทุก field ให้ LLM. `provider_results`, `tasks`, `attempts`, `bundle_digest` ส่วนใหญ่ใช้ audit/reproducibility; ไม่มีการต่อ JSON เหล่านี้ทั้งก้อนใน `composer.py:1193-1222`.

### 4. Transformation, template และตัวอย่าง prompt จริง

เส้นทาง ENV-01: `artifacts/fresh_rescan_env01_20261223T020130Z/scan/trivy_report.json` และ package evidence → collector Bundle → `observations`/identity/provenance → `PatchInputAssembler.assemble` จัดกลุ่ม → `_contract_input` สร้าง component/vulnerability/image/controls → `_context_fields` เลือก context → `format_patch_prompt_input` สร้าง bounded evidence text → `PatchPromptComposer.compose` ต่อ instructions, binding, context, schema → `final_prompt.txt` (`assembler/core.py:170-244`, `composer.py:548-671,938-959,1193-1222`, `pipeline.py:297-302`). การผูก raw report กับแต่ละ observation ให้ยึด `evidence_reference_ids` ใน Bundle; ไม่ควรอนุมานจากชื่อไฟล์อย่างเดียว.

- Profile family: `artifacts/pilot10_env04_20261223T050815Z/profiles_with_package_db/{viper,self_patch,fixing_outside_the_box}/final_prompt.txt` มี `REQUESTED STRATEGY` เป็น `PACKAGE_CHANGE`, `TARGETED_OS_PACKAGE`, `FOB-31` ตามลำดับ. Profile definition/binding และ response contract มาจาก strategy config (`composer.py:46-69,1199-1221`). FOB ตัวอย่างนี้ใช้ v2 module path ที่ประกอบใหม่ด้วย selected definitions (`composer.py:1223-1261`).
- Universal family: `.../profiles_with_package_db/universal/final_prompt.txt` ใช้ `UNIVERSAL_STRATEGY`; ไม่รับ mechanism modules และขอให้เลือกเฉพาะแนวทางที่ evidence รองรับ (`composer.py:780-781,1211`).
- Direct Zero-Shot family: `research/ROUND-01/pilot-10/ENV-01/zero-shot-limit-raised-20261223T190800Z/profiles/zero_shot_vulnerability_repair/final_prompt.txt` ใช้ `research_profiles/zero_shot_vulnerability_repair/prompt.md` แทน Composer formatter; แทน `{{EVIDENCE_BUNDLE}}` ด้วย JSON ทั้ง Bundle และ `{{RESPONSE_CONTRACT}}` ด้วย contract/schema (`profile_pipeline.py:65-116`). `generation.json:9-16,65` ระบุ `source.path` เป็น required predicate และขนาด Bundle สูงสุด 262144 bytes.
- Legacy mechanism templates มี `PACKAGE_CHANGE`, `DEPENDENCY_CHANGE`, `ARTIFACT_REPLACEMENT`, `BASE_IMAGE_CHANGE` (`templates/library.py:14-20`). ใช้ `StrategyTemplate.render_instructions` เมื่อไม่มี direct response contract; หลักฐานที่ตรวจใน artifact นี้มี prompt ตัวอย่างของ profile/universal/direct ตามรายการข้างต้น จึงไม่อ้างว่าพบการส่ง LLM จริงครบทุก legacy template.

`final_prompt.txt` มีบรรทัด `MODE: ...` นำหน้าข้อความจาก `PromptResult.prompt` (`pipeline.py:302`). ไฟล์ `input_prompt.txt` ใน recording คือหลักฐานที่ใกล้การส่ง LLM กว่าไฟล์ generation output; ต้องเทียบตาม run เดียวกันก่อนกล่าวว่า byte-for-byte เหมือนกัน.

### 5. Minimum input หากแยก generator ออกมา และ oracle dependency

- **Profile:** Bundle v2 ที่ validate ผ่านและมี facts/identities/references เพียงพอต่อ `decide` และ readiness ของ selected strategy, `profile_id`, `definitions.json`, `generation.json`, `decision.py`, controls ที่เป็น authority, config limits; Host Authority ที่ profile ต้องใช้ต้องเตรียมตาม contract เดิม (`cli.py:234-242`, `profile_pipeline.py:55-57,120-183`). `patch_prompt_input.json` และ sidecars สร้างใหม่ได้จากสิ่งเหล่านี้.
- **Universal:** Bundle ที่ validate ผ่าน, `strategy=UNIVERSAL_STRATEGY`, controls required ของ `strategy_contracts.json`, PromptConfig; ไม่ต้องมี research profile definition หรือ mechanism module (`composer.py:780-781,870-884`).
- **Mechanism template:** Bundle ที่ validate ผ่าน, strategy หนึ่งในสี่ของ `templates/library.py`, PromptConfig/controls; modules optional หากต้องการ definition selection แบบ v2 (`composer.py:778-789,1223-1261`).
- **Direct Zero-Shot:** Bundle ที่ validate ผ่าน, มี `source.path` เพื่อ mode พร้อมสร้าง patch, `generation.json`, `prompt.md`, response contract; control input ภายนอกไม่ถูกใส่ใน effective controls ของ branch นี้ นอกจาก `fix_strategy` ที่สร้างใน code (`profile_pipeline.py:65-119`).

ใน path ที่ตรวจ ไม่พบการอ่าน developer patch หรือ ground truth โดย generator (`composer.py:778-1297`, `profile_pipeline.py:43-119`). จึงไม่ต้องเตรียม known-good patch เพื่อ **สร้าง** prompt. อย่างไรก็ดี `fixed_version`/candidate และ profile definitions อาจบรรจุความรู้ remediation จาก scanner/advisory หรือการกำหนดของผู้วิจัย; ความเป็นอิสระจาก oracle ของข้อมูลต้นทางทุกชิ้นต้องตรวจ provenance ราย field ไม่สามารถสรุปจากการไม่อ่านไฟล์ ground truth เพียงอย่างเดียว. Patch จริง/ผลทดสอบเป็นข้อมูล downstream สำหรับประเมิน ไม่ใช่ input ขั้นต่ำของ prompt generator.

**ขอบเขตตัวอย่างทุก profile ที่มีใน source:** `PROFILE_NAMES` ระบุ `viper`, `self_patch`, `fixing_outside_the_box`; Direct ระบุ `zero_shot_vulnerability_repair` (`standalone_patch_assist/profile_pipeline.py:21-24`). `ponta` และ `death_is_not_the_end` มี research profile นอก tuple นี้ใน source ปัจจุบัน; พบ `research/research_profiles_rd01/sa_revision_20261220/rd05_implementation_offline/ponta_unique_ready/final_prompt.txt` เป็น historical/offline artifact แต่ไม่ควรนับเป็น prompt ที่ `profile-generate` ปัจจุบันส่งได้โดยตรง. การตรวจครั้งนี้พบ `input_prompt.txt` ของ recording สำหรับ profile ที่ส่งจริงใน `research/ROUND-01/pilot-10/recording/opencode_responses/20261224T060117Z/`; Zero-Shot ที่อ้างด้านบนเป็น generated prompt จึงยังไม่ยืนยัน actual model submission ของ family นั้น.
