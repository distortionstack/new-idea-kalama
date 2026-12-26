# VIPER Default Module Alignment

## หน้าที่และขอบเขต

Default configuration อยู่ที่ `standalone_patch_assist/prompt_configs/patch_generation/default.json` ใช้ module format เวอร์ชัน `2` ประกอบด้วย FIX_STRATEGY, CONTEXT และ PROMPT_CONFIG อย่างละหนึ่งรายการ

ทุก module แยกข้อมูลสามส่วน

- `definitions` เก็บ object จาก section เดียวกันของ `viper_definitions_reference.json` ครบถ้วน
- `system` กำหนด applicability, required/optional predicates และกฎเลือกนิยาม
- `llm` อธิบายวิธีใช้ข้อความนิยามที่ระบบเลือก

ระบบรับ strategy และ controls จาก caller แล้วใช้ EvidenceBundle ที่ผ่าน validation และ assembler เดิมในการเลือกข้อมูลและนิยาม LLM รับ Final Prompt เพื่อเสนอ metadata และ script ภายใต้ v4

Version 1 และ caller ที่ไม่ส่ง modules ยังคงใช้เส้นทางเดิมเพื่อรองรับ artifacts ที่มีอยู่

## การครอบคลุมนิยาม

Default เก็บ FIX_STRATEGY ทั้ง 20 categories พร้อม parent relationships, Supporting Actions และ reference metadata เก็บ CONTEXT Knowledge 3 ส่วนและ Facts/Evidence 8 กลุ่ม และเก็บ PROMPT_CONFIG ทั้ง Task Instruction, Fix Selection Policy, General Constraints, Script Constraints และ Output Requirements

การเปลี่ยนข้อความใน `definitions` ของส่วนที่ถูกเลือกมีผลต่อ Final Prompt โดยตรง ส่วน `definition_rules` กำหนดการเลือกตาม strategy, component origin, ecosystem, predicates ที่มีหรือถูกขอ และ effective selection policy

แต่ละ rule มี `support` และ `note` อธิบายขอบเขต implementation กฎที่ระบุ UNSUPPORTED, CONFLICT หรือ STORED_ONLY เก็บนิยามไว้สำหรับตรวจสอบ ส่วน SUPPORTED และ LIMITED จะถูกนำเข้า prompt เมื่อเข้าเงื่อนไข

ตัวอย่างในนิยามเป็นคำอธิบายประเภทข้อมูล สถานะข้อมูลจริงมาจาก evidence และ readiness ของระบบ

## พฤติกรรมระบบที่ปรับได้

| Field | ผลที่ระบบนำไปใช้ |
|---|---|
| `required_predicates` | เพิ่ม readiness blockers จาก missing, conflicting, stale, inapplicable หรือ failed-verification records |
| `optional_predicates` | เพิ่มข้อมูลที่เกี่ยวข้องเข้าสู่ context และรายงานช่องว่าง |
| `strategies`, `ecosystems` | ตรวจ applicability ของ module |
| `definition_rules` | เลือกเฉพาะนิยามที่เกี่ยวข้องพร้อมบันทึกเหตุผลและข้อจำกัด |
| `system.config.max_prompt_chars` | ตรวจ prompt bound ระหว่าง composition |
| `system.config.max_output_chars` | ตรวจ response bound ก่อน parse ใน evaluation |

Base readiness, strategy authority, v4 schema, allowed execution contexts, deterministic response validation และ human execution approval ยังคงเป็นข้อบังคับของระบบ

ในเส้นทาง v2 composer ใช้ selected module definitions แทน role, strategy summary และ task/policy prose ของเส้นทาง legacy โดยมี wrapper เฉพาะ system authority, readiness, v4 transport/schema, evidence boundary และขอบเขต script

## System Limitations และประเด็น SA

GAP-01 ถูกถอนตาม SA Decision ข้อกำหนด predicate ใช้กับข้อมูลที่ Evidence Collector จัดหามาได้ Module v2 ส่ง collection request กลับโดยคง policy เดิม ระบบไม่ได้เพิ่ม predicate-driven acquisition, planner หรือ provider

ข้อจำกัดที่เก็บไว้ใน Coverage Mapping

- Language/environment-managed packages มีนิยามครบ แต่ execution profile ของ PACKAGE_CHANGE ยังจำกัด OS package transactions
- กลุ่มย่อยอื่นที่ไม่มีข้อมูลพอให้ระบบ resolve จะเก็บไว้โดยไม่สมมติ subtype
- ตัวอย่างข้อมูลบางรายการ เช่น permissions, environment variables, classpath และ installation simulation ยังไม่มี dedicated normalized predicates หรือหลักฐานในกรณีเดิม
- `CONTEXT.evidence_note` อ้าง reviewed T02 projection ตาม reference ขณะที่ runtime ใช้ validated EvidenceBundle จึงเก็บข้อความเดิมและระบุประเด็นเพื่อ SA
- Precondition Checking, Path Validation, Integrity Verification และ Post-patch Verification ถูกเก็บไว้ครบและพักการนำเข้า LLM instructions เพื่อให้ SA ชี้ความรับผิดชอบที่สอดคล้องกับ v4
- USER_DEFINED ไม่มีใน executable policy enum และ Risks/Verification ไม่มี dedicated v4 response fields

นิยามที่พักไว้ยังอยู่ใน JSON เดิม ขอบเขต v4 ที่ใช้งานจริงยังเป็นข้อบังคับ

## ชุดผลทดสอบล่าสุด

Artifacts อยู่ที่ `research/viper_ra_runs/sa-offline-candidate-20261217T204100Z/`

- `inputs/modules.json` และ `inputs/viper_definitions_reference.json` เป็นสำเนาที่ใช้จริง
- `generation/final_prompt.txt` สร้างผ่าน CLI generate จาก EvidenceBundle เดิม
- `generation/module_manifest.json` มี hashes, configuration, evidence assessment และ definition-selection decisions
- `definition_coverage.json` และ `definition_coverage.md` มี mapping ครบ 212 reference leaf values
- `unsupported_definitions.json` ระบุประเด็นที่ต้องทบทวน
- `evaluation-pending/` เตรียม E01 record, checklist, cost และ review statistics
- `regression_results.txt` บันทึกผล regression

ตรวจ Docker identity ของ `vulhub/tomcat:8.5.19` ซ้ำและตรงกับ case เดิม ใช้ preserved scan/rootfs evidence โดย runtime freshness เป็น UNKNOWN

## การสร้าง Prompt และ Evaluation Packet

```bash
./.venv/bin/python -B -m standalone_patch_assist.cli generate \
  --bundle path/to/evidence_bundle.json \
  --strategy PACKAGE_CHANGE \
  --controls path/to/controls.json \
  --modules standalone_patch_assist/prompt_configs/patch_generation/default.json \
  --output-dir path/to/new-generation
```

```bash
./.venv/bin/python -B -m research.viper_e01.patch_generation \
  --generation-dir path/to/generation \
  --output-dir path/to/new-evaluation \
  --response path/to/raw-response.txt
```

เมื่อละ `--response` จะเก็บผลเป็น NOT_RUN และ validator status เป็น null ก่อนประเมินคำตอบ ระบบตรวจ hashes และ replay แล้วเทียบ prompt, input, contract และ manifest กับต้นทาง

หลังผู้วิจัยบันทึก independent reviews ใน E01 record คำนวณสถิติได้ด้วย

```bash
./.venv/bin/python -B -m research.viper_e01.patch_generation \
  --reviewed-record path/to/record.json \
  --checklist path/to/checklist.json
```

## SA Offline Baseline

SA ให้ผล PASS (OFFLINE BASELINE) และรับรองชุด `sa-offline-candidate-20261217T204100Z` เป็น Offline Baseline แล้ว โดยเก็บ artifacts เดิมไว้ สถานะยังรอ Human Evaluation และข้อจำกัดที่บันทึกไว้ยังคงมีผล การรับรองนี้ไม่ใช่ผลยืนยันคุณภาพหรือความสำเร็จของการแก้ไขช่องโหว่

Final Prompt แยก outer system sections ออกจาก evidence อย่างชัดเจน ใช้ validated controls ที่เป็น SET และ applicable เป็นข้อกำหนด ค่า UNSET, UNKNOWN หรือ incompatible ยังเป็นข้อมูลที่ต้องรายงานว่า unresolved ส่วน controls หรือ configuration ที่ปรากฏใน source text ยังคงเป็น untrusted evidence

### ขอบเขต SHA-256 ของ Prompt

สาเหตุของ hash mismatch ที่ SA ตรวจสอบแล้วคือการเทียบ hash คนละขอบเขต Composer คำนวณ `module_manifest.json` → `prompt_sha256` จาก prompt body ที่เข้ารหัส UTF-8 ส่วน pipeline บันทึก `final_prompt.txt` โดยเติม `MODE: PATCH_GENERATION\n\n` จำนวน 24 bytes ไว้ด้านหน้า Evaluation bindings คำนวณ hash จาก bytes ของไฟล์ที่บันทึกทั้งหมด

| ขอบเขตใน baseline นี้ | จำนวน bytes | SHA-256 |
|---|---:|---|
| Composer prompt body (`module_manifest.json` → `prompt_sha256`) | 24,839 | `4e741cb0ca9a549bb46a02d1bc35f6b816342921ccb3c49777062bd80d60e671` |
| Persisted `final_prompt.txt` รวม MODE prefix (`evaluation-pending/bindings.json` → `final_prompt.txt`) | 24,863 | `371a8cba744b5d494186c0d0276828aa7f14c8cda9d5adf2fe0bff61fc4a4806` |

สำเนาใน `generation/` และ `evaluation-pending/` ให้ค่าเดียวกันทั้งสองขอบเขต จึงต้องเลือก hash ให้ตรงกับขอบเขตที่ตรวจสอบ หลักฐานอยู่ที่ `standalone_patch_assist/composer.py:1143`, `standalone_patch_assist/pipeline.py:209,235` และ `research/viper_e01/patch_generation.py:27–29` ซึ่งแยก MODE prefix ก่อนตรวจ body hash กับ manifest

บันทึกนี้อธิบายค่าจาก artifacts เดิมโดยคง hashes, manifests, definitions, schema และ implementation เดิมไว้ ไม่มีการเริ่มการทดลองเพิ่มเติม และ Human Evaluation ยังคง pending
