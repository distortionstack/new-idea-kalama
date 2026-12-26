# VIPER Patch Generation Modules

## ขอบเขต

ระบบรับ FIX_STRATEGY จาก caller ผ่าน CLI/API แล้วอ่าน JSON Modules ก่อนประเมิน evidence และประกอบ Final Prompt ด้วย composer เดิม การเปิดใช้ Modules ใช้ตัวเลือก `--modules` หรือ keyword `modules=` ส่วน caller เดิมใช้เส้นทางเดิมได้

`standalone_patch_assist/modules.py` รับ module configuration เวอร์ชัน `1` ที่มี FIX_STRATEGY, CONTEXT และ PROMPT_CONFIG อย่างละหนึ่งรายการ ทุก module มี `kind`, `id`, `version`, `system` และ `llm`

## System-readable configuration

FIX_STRATEGY และ CONTEXT ใช้ข้อกำหนดต่อไปนี้

| Field | พฤติกรรมระบบ |
|---|---|
| `required_predicates` | ค้น records ใน assembler view และเพิ่ม gate เมื่อข้อมูลขาด ขัดแย้ง stale, inapplicable หรือ failed verification |
| `optional_predicates` | เลือกข้อมูลเพิ่มเติมเข้าสู่ context และบันทึกช่องว่างตามสภาพจริง |
| `strategies` | ตรวจ applicability กับ strategy ของ caller รายการว่างรองรับทั้งสี่ strategy เดิม |
| `ecosystems` | ตรวจ applicability กับ ecosystem ที่ normalize แล้ว ค่าไม่ตรงหรือระบุไม่ได้จะถูกปฏิเสธ |
| `selection` | รองรับ `ALL_MATCHING_RECORDS` เก็บ records ที่ตรงทุกตัวพร้อม references |
| `on_missing` | รองรับ `INFORMATION_REQUIRED` สำหรับข้อมูลจำเป็น |
| `on_conflict` | รองรับ `PRESERVE_AND_BLOCK` สำหรับข้อมูลจำเป็น |

CONTEXT เพิ่ม `planner_providers` เพื่อจำกัด provider ที่ existing automatic acquisition planner จะจัดงานให้ รายการนี้ควบคุมการเลือก provider ของ planner ส่วน acquisition ของ source ยังคงใช้ collection policy, source inputs และ resource limits เดิม การปิด acquisition ที่ caller ระบุยังมีผล ต้องใช้ policy สำหรับกำหนด network, local roots และ Docker metadata access

PROMPT_CONFIG ใช้ `system.config` ที่รองรับ `max_prompt_chars` และ `max_output_chars` ระบบตรวจ prompt limit ระหว่าง composition และตรวจ output limit ก่อน parse คำตอบใน evaluation packet

`llm` เป็นข้อความอธิบายจาก configuration ที่เชื่อถือได้สำหรับประกอบ prompt แยกจาก `system` การปรับข้อความส่วนนี้ไม่กำหนด provider, strategy, readiness หรือ schema

ข้อกำหนดเดิมของ assembler และ deterministic validation ยังเป็น gate ร่วมกับ module requirements Modules เพิ่มข้อกำหนดได้ ส่วน strategy และ v4 schema มาจากระบบ

## ความสามารถที่ยังไม่รองรับ

- predicate หรือ provider ใหม่ที่ระบบเดิมไม่มี
- arbitrary expressions, scripts หรือ custom evaluators ใน JSON
- การกำหนดวิธี acquisition ใหม่ผ่าน JSON หรือให้ LLM ค้นหลักฐานแทนระบบ
- การเปลี่ยน strategy จาก module หรือจากคำตอบ LLM
- การเปลี่ยน Output Contract ผ่าน module

Unsupported fields, predicates, providers และ missing/conflict policies ถูกปฏิเสธอย่างชัดเจน การเพิ่ม required predicate ตรวจข้อมูลที่จัดหามาได้ตาม collector capabilities และ policy เดิม เมื่อแหล่งข้อมูลยังไม่มี ระบบรายงานช่องว่างแทนการรับรองว่าค้นข้อมูลครบทุกแหล่งแล้ว

## การใช้งาน

Default configuration อยู่ที่ `standalone_patch_assist/prompt_configs/patch_generation/default.json`

```bash
./.venv/bin/python -B -m standalone_patch_assist.cli generate \
  --bundle path/to/evidence_bundle.json \
  --strategy PACKAGE_CHANGE \
  --controls path/to/controls.json \
  --modules standalone_patch_assist/prompt_configs/patch_generation/default.json \
  --output-dir path/to/new-generation
```

`run` รองรับ `--modules` เช่นกัน โดยโหลด configuration จากไฟล์หนึ่งครั้งและใช้ mapping เดียวกันทั้ง collection และ composition Caller เป็นผู้เลือก image, strategy, findings และแหล่งข้อมูลให้ระบบประมวลผล

ผลลัพธ์เพิ่ม `module_manifest.json`, `generation_config.json` และ `contract_configuration.json` เมื่อเปิดใช้ Modules Manifest มี configuration, hashes, records ที่เลือก และผลประเมิน required/optional predicates

## Default case และหลักฐาน

ชุดส่งมอบอยู่ที่ `research/viper_ra_runs/default-20261217T190554Z/`

- ตรวจ Docker image `vulhub/tomcat:8.5.19` และ identity ผ่าน daemon จริง
- ใช้ Trivy report และ rootfs package database snapshot ที่เก็บไว้จาก manual demo
- เลือก `CVE-2021-2163`, `PACKAGE_CHANGE` และ controls จาก case เดิม
- `cli run` เรียก collector เดิมกับ local inputs และ network limit เป็นศูนย์ แล้วสร้าง Final Prompt
- Default ได้ `PATCH_GENERATION`
- Alternative FIX_STRATEGY เพิ่ม `package.manager` เป็นข้อมูลจำเป็นและเปลี่ยนนิยาม ได้ `PATCH_GENERATION`
- Alternative CONTEXT เพิ่ม `runtime.version` เป็นข้อมูลจำเป็น ได้ `INFORMATION_REQUIRED`
- Alternative PROMPT_CONFIG กำหนด output limit 8000 characters
- ทั้งสี่กรณีใช้ response schema v4 เดียวกัน
- รายละเอียดอยู่ใน `environment.json`, `inputs/`, `flexibility_results.json` และแต่ละ generation directory

การตรวจ image identity ปัจจุบันไม่ยืนยันความสดใหม่ของ historical scan หรือ runtime snapshot ค่า runtime freshness จึงเป็น UNKNOWN

## Evaluation

```bash
./.venv/bin/python -B -m research.viper_e01.patch_generation \
  --generation-dir path/to/generation \
  --output-dir path/to/new-evaluation \
  --response path/to/raw-response.txt
```

หากยังไม่มีคำตอบ ให้ละ `--response` ผลจะเป็น NOT_RUN และ validator status เป็น null

API `build_packet()` รับ model provenance และ cost measurements ที่ทราบจริงได้ ก่อนรับคำตอบจะตรวจ hashes และ replay generation แล้วเทียบ prompt, input, contract และ manifest กับต้นทาง

Packet เก็บ Final Prompt, EvidenceBundle, config, contract, checklist, E01 record, bindings และ statistics เมื่อมีคำตอบจะเพิ่ม raw response, metadata และ script proposal รายการ review แยกจากผล parse/validator และว่างจนกว่าผู้วิจัยจะบันทึกผล

หลังผู้วิจัยตรวจ record แล้ว คำนวณสถิติใหม่ได้ด้วย

```bash
./.venv/bin/python -B -m research.viper_e01.patch_generation \
  --reviewed-record path/to/record.json \
  --checklist path/to/checklist.json
```

สถิติแสดงผู้ตรวจ ข้อที่ตรวจแล้ว ผลตัดสินที่ตรงกันหรือต่างกัน และงานที่รอตรวจ ข้อมูลที่ยังไม่ได้ตรวจไม่ถูกนับเป็นความสำเร็จของ remediation
