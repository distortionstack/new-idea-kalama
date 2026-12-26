# คู่มือใช้งาน Patch Assist Prompt Generator

คู่มือนี้อธิบาย standalone Patch Assist ในโปรเจกต์ `new-idea-kalama` ตั้งแต่การใช้ evidence ที่มีอยู่ สร้าง prompt ส่งให้ LLM และตรวจคำตอบ โดยตัว generator **ไม่เรียก LLM และไม่รันสคริปต์แก้ไข** ตัวอย่างทั้งหมดให้รันจากโฟลเดอร์โปรเจกต์

## ภาพรวม

1. Evidence Collector รวบรวมหลักฐานเป็น `EvidenceBundle` JSON
2. Prompt Generator ตรวจ bundle ประกอบหลักฐานกับ strategy และ controls แล้วสร้าง `final_prompt.txt`
3. ผู้ใช้ส่ง prompt ไปยัง LLM ที่เลือก และบันทึกคำตอบ
4. Validator ตรวจโครงสร้าง ความสอดคล้อง และ syntax แบบจำกัดขอบเขต
5. มนุษย์ตรวจและอนุมัติแยกต่างหาก ส่วนการรันและการตรวจผลจริงเป็นหน้าที่ของระบบฝั่ง executor และ verification

คำว่า `CONSISTENT` หมายถึงผ่านการตรวจที่ validator รองรับ ไม่ใช่การอนุมัติให้รัน การรับประกันความปลอดภัย หรือหลักฐานว่า CVE ได้รับการแก้ไขแล้ว

## 1. เตรียมการ

```bash
cd /home/distorion/kalama-labs-area/new-idea-kalama
./.venv/bin/python -m standalone_patch_assist.cli --help
```

ตัวอย่างใช้ virtual environment ที่มีอยู่ในโปรเจกต์ และต้องมี dependencies ของโปรเจกต์รวมถึง `jsonschema` หากไม่มี `.venv` ต้องจัดเตรียม Python environment ของโปรเจกต์ก่อน

ดูตัวเลือกของแต่ละคำสั่งได้ด้วย:

```bash
./.venv/bin/python -m standalone_patch_assist.cli generate --help
./.venv/bin/python -m standalone_patch_assist.cli validate --help
./.venv/bin/python -m standalone_patch_assist.cli collect --help
./.venv/bin/python -m standalone_patch_assist.cli run --help
```

## ตัวอย่างตั้งแต่เก็บหลักฐานจนได้ prompt

เลือกทำตามลำดับ `collect → validate → generate → ตรวจ readiness → ส่งให้ LLM → ตรวจคำตอบ` ด้านล่าง ตัวอย่างนี้ใช้ Trivy report ที่เก็บอยู่แล้วในโปรเจกต์ จึงไม่ต้องสแกนหรือเริ่ม container ใหม่ สำหรับงานของคุณให้เปลี่ยน image, report และ CVE ให้ตรงกัน

### ขั้นที่ 1: เตรียม input

Collector ต้องได้รับ image reference หรือไฟล์ JSON ระบุตัวตน image และไฟล์ Trivy report แบบ JSON เลือก CVE ที่อยู่ใน report ด้วย `--finding` ตัวอย่างนี้ใช้ report จริงที่เก็บไว้:

```bash
cd /home/distorion/kalama-labs-area/new-idea-kalama
ls -l output/trivy/before/scan_2026-10-24_Tz4d6.json
```

หากยังไม่มี report ต้องสร้างด้วยขั้นตอน scanner ของระบบก่อน คำสั่ง Patch Assist ด้านล่าง **ไม่รัน Trivy ใหม่** และ CLI นี้ไม่มีตัวเลือกส่ง running container ID เพื่อเก็บข้อมูลจาก container โดยตรง

### ขั้นที่ 2: เรียก Collector สร้าง bundle

```bash
./.venv/bin/python -m standalone_patch_assist.cli collect \
  --image 'cve-2017-15715-apache@sha256:8c5d67f2f7a002840492212dae707789dcd390423339fff709bfc7d7205e1632' \
  --trivy-report output/trivy/before/scan_2026-10-24_Tz4d6.json \
  --finding CVE-2018-17199 \
  --output-dir /tmp/patch-guide-collect-2026
```

คำสั่งจะแสดง JSON ที่มี `bundle_id` และ path `/tmp/patch-guide-collect-2026/evidence_bundle.json` นี่คือ bundle สำหรับขั้นถัดไป `collect` รับ `--finding` ซ้ำได้ และรับ `--supporting-evidence` เป็น path ของ JSON หลักฐานเพิ่มเติมได้หลายไฟล์ แต่ข้อมูลต้องมีรูปแบบที่ provider รองรับ

### ขั้นที่ 3: ตรวจ bundle

```bash
./.venv/bin/python -m standalone_patch_assist.cli validate \
  --bundle /tmp/patch-guide-collect-2026/evidence_bundle.json
```

หากผลแสดง `valid: true` แปลว่า bundle ผ่านการตรวจ contract ไม่ได้แปลว่าหลักฐานครบหรือยืนยัน candidate แล้ว

### ขั้นที่ 4: สร้าง prompt จาก bundle ที่เพิ่งสร้าง

```bash
./.venv/bin/python -m standalone_patch_assist.cli generate \
  --bundle /tmp/patch-guide-collect-2026/evidence_bundle.json \
  --strategy PACKAGE_CHANGE \
  --controls '{"fix_strategy":"PACKAGE_CHANGE","component_origin":"OS_PACKAGE","fix_source":"PACKAGE_REPOSITORY","fix_selection_policy":"MINIMUM_FIXED"}' \
  --output-dir /tmp/patch-guide-prompt-2026
```

**ข้อจำกัดที่พบจากการทดลองตัวอย่างนี้:** `collect` สร้าง bundle ได้ แต่ `generate` กับ bundle ใหม่นี้เกิด `FormattingLimitError: essential formatted output exceeds bounds` จึงยังใช้ตัวอย่างดังกล่าวสร้าง prompt จนจบไม่ได้ใน implementation ปัจจุบัน การเพิ่ม `max_prompt_chars` เพียงอย่างเดียวไม่แก้เพราะ formatter มีขีดจำกัดภายในอีกชั้น อย่าตัดหลักฐานสำคัญทิ้งเพื่อให้ผ่าน

สำหรับทดลองขั้นที่เหลือ ใช้ bundle B01 ที่เก็บไว้แล้วและผ่านการสร้าง prompt แทน:

```bash
./.venv/bin/python -m standalone_patch_assist.cli generate \
  --bundle standalone_patch_assist/artifacts/ec-fix-01/B01_PACKAGE_CHANGE/evidence_bundle.json \
  --strategy PACKAGE_CHANGE \
  --controls '{"fix_strategy":"PACKAGE_CHANGE","component_origin":"OS_PACKAGE","fix_source":"PACKAGE_REPOSITORY","fix_selection_policy":"MINIMUM_FIXED"}' \
  --output-dir /tmp/patch-guide-accepted-b01
```

bundle สำเร็จรูปนี้มาจากการรวบรวมครั้งก่อน ไม่ใช่ผลจากขั้นที่ 2 และอาจมีข้อมูลไม่ครบหรือไม่เป็นปัจจุบันสำหรับเป้าหมายปัจจุบัน

### ขั้นที่ 5: ตรวจความพร้อมและเปิด prompt

```bash
cat /tmp/patch-guide-accepted-b01/readiness.json
cat /tmp/patch-guide-accepted-b01/final_prompt.txt
```

ดู `generation_readiness`, `missing_evidence` และ conflicts หากข้อมูลไม่พอ ต้องกลับไปจัดหาหลักฐาน อย่าสมมติ candidate เอง `execution_readiness` เป็นอีกเรื่องหนึ่ง ความพร้อมสร้าง prompt ไม่ใช่การอนุมัติรัน

### ขั้นที่ 6: ส่งให้ LLM และตรวจคำตอบ

ส่ง `final_prompt.txt` ทั้งหมดผ่านช่องทาง LLM ที่เลือก จากนั้นบันทึกคำตอบทั้ง metadata block และ script block ลง `/tmp/patch-assist-response.txt` ใช้ตัวอย่าง Python ในหัวข้อ 6 ตรวจคำตอบด้วย bundle และ controls ชุดเดียวกับที่สร้าง prompt หากผล `MANUAL_REVIEW` ต้องตรวจโดยคน และแม้ได้ `CONSISTENT` ก็ยังต้องพิจารณาอนุมัติแยกต่างหาก หลัง execution ระบบ verification ต้องตรวจผลจริงอีกครั้ง

### หลักฐานเพิ่มเติมมาจากไหน

ค่าเริ่มต้นไม่ได้ค้นทุกแหล่งให้อัตโนมัติ หากต้องการข้อมูล local context หรือ candidate เพิ่ม สามารถกำหนด collection policy ด้วย `--policy` เป็น JSON หรือ path ไปยัง JSON เช่น โครงสร้างต่อไปนี้สำหรับ dependency ใน build context ที่เตรียมไว้แล้ว:

```json
{
  "automatic_acquisition": true,
  "read_only": true,
  "acquisition": {
    "enabled": true,
    "local_context_roots": ["/absolute/path/to/project"]
  }
}
```

บันทึกเป็นไฟล์ เช่น `/tmp/collector-policy.json` แทน path ให้เป็นโฟลเดอร์จริง แล้วเพิ่ม `--policy /tmp/collector-policy.json` ในคำสั่ง `collect` หรือ `run` การอ่าน context ไม่รับประกันว่าจะพบข้อมูลครบ ส่วน artifact replacement อาจต้องระบุ `artifact_roots` และ `artifact_candidates`; Maven อาจต้องระบุ `maven_rootfs_roots` หรือ repository และ policy ที่อนุญาต แหล่งข้อมูลที่ไม่ได้ระบุไม่ควรถูกสมมติว่าค้นพบแล้ว ดูรูปแบบ policy ที่ใช้งานจริงใน `artifacts/ec-fix-01/B02_ARTIFACT_REPLACEMENT/reproducibility.json` และ `B03_DEPENDENCY_CHANGE/reproducibility.json`

`run` รวม `collect` และ `generate` ในคำสั่งเดียวตามหัวข้อ 7 แต่ยังมีข้อจำกัดของทั้งสองขั้นเหมือนเดิมและอาจเจอ formatter error เช่นเดียวกับตัวอย่างข้างต้น

## 2. ตรวจ evidence bundle ที่มีอยู่

ตัวอย่าง B01 เป็นข้อมูลจริงที่เก็บไว้แล้ว ไม่ต้องรัน scanner หรือสร้าง container ใหม่:

```bash
./.venv/bin/python -m standalone_patch_assist.cli validate \
  --bundle standalone_patch_assist/artifacts/ec-fix-01/B01_PACKAGE_CHANGE/evidence_bundle.json
```

ผลเป็น JSON ที่มี `valid: true`, `bundle_id`, `contract_version` และ `collection_status` หาก bundle ไม่ถูกต้อง คำสั่งจะแสดง error และคืน exit code `2` การผ่านขั้นนี้ยืนยันรูปแบบ bundle ตาม Collector contract ไม่ได้ยืนยันว่าหลักฐานเพียงพอสำหรับเสนอ patch

หากต้องการบันทึกผล ใช้ `--output /path/to/validation.json` โดยเลือก path ใหม่ที่เขียนได้

## 3. สร้าง prompt จาก bundle

ตัวอย่าง B01 เลือกแก้ OS package และกำหนด controls อย่างชัดเจน:

```bash
./.venv/bin/python -m standalone_patch_assist.cli generate \
  --bundle standalone_patch_assist/artifacts/ec-fix-01/B01_PACKAGE_CHANGE/evidence_bundle.json \
  --strategy PACKAGE_CHANGE \
  --controls '{"fix_strategy":"PACKAGE_CHANGE","component_origin":"OS_PACKAGE","fix_source":"PACKAGE_REPOSITORY","fix_selection_policy":"MINIMUM_FIXED"}' \
  --output-dir /tmp/patch-assist-b01
```

คำสั่งแสดง JSON สรุป `mode`, `readiness` และ path ของไฟล์ที่สร้าง แล้วอ่าน prompt ได้ด้วย:

```bash
cat /tmp/patch-assist-b01/final_prompt.txt
```

`--output-dir` มีค่าเริ่มต้นเป็น `output` และไฟล์ชื่อเดิมในโฟลเดอร์ปลายทางจะถูกเขียนทับ ควรเลือกโฟลเดอร์ใหม่สำหรับแต่ละงาน อย่าใช้โฟลเดอร์ artifact ประวัติเป็นปลายทาง

### ไฟล์ผลลัพธ์

| ไฟล์ | หน้าที่ |
| --- | --- |
| `final_prompt.txt` | prompt ฉบับเต็มสำหรับส่งให้ LLM รวมคำสั่งและ schema |
| `evidence_bundle.json` | สำเนา bundle ที่ใช้เป็น input |
| `patch_prompt_input.json` | ข้อมูลที่ประกอบแล้วสำหรับสร้าง prompt |
| `evidence_coverage.json` | ภาพรวม coverage และข้อมูล reproducibility |
| `readiness.json` | สถานะความพร้อมสำหรับ generation และ execution แยกกัน |
| `response_schema.json` | schema ของ metadata เมื่อ objective มี response contract |

ตรวจ `readiness.json` ก่อนใช้ prompt: ความพร้อมสำหรับสร้างข้อเสนอไม่ใช่ความพร้อมหรือสิทธิ์ในการ execute และข้อมูลที่ขาดอาจทำให้ผลเป็น `INFORMATION_REQUIRED` ได้

### ทดลอง strategy อื่นด้วย evidence ที่เก็บไว้

```bash
./.venv/bin/python -m standalone_patch_assist.cli generate \
  --bundle standalone_patch_assist/artifacts/ec-fix-01/B02_ARTIFACT_REPLACEMENT/evidence_bundle.json \
  --strategy ARTIFACT_REPLACEMENT \
  --output-dir /tmp/patch-assist-b02

./.venv/bin/python -m standalone_patch_assist.cli generate \
  --bundle standalone_patch_assist/artifacts/ec-fix-01/B03_DEPENDENCY_CHANGE/evidence_bundle.json \
  --strategy DEPENDENCY_CHANGE \
  --output-dir /tmp/patch-assist-b03
```

เมื่อไม่ส่ง `--controls` ค่าที่ไม่ได้ระบุจะยังไม่ถูกสมมติขึ้น ตัวอย่างนี้จึงอาจได้ controls และ readiness ต่างจาก artifact ที่สร้างไว้ด้วย controls ครบถ้วน Strategy ที่รองรับมี `PACKAGE_CHANGE`, `DEPENDENCY_CHANGE`, `ARTIFACT_REPLACEMENT` และ `BASE_IMAGE_CHANGE` โดยควรเลือกให้ตรงกับหลักฐานและขอบเขตงาน

## 4. Controls และ config

`--controls` รับ JSON object โดยตรง หรือ path ของไฟล์ JSON object เช่น `/tmp/controls.json` ชื่อ key ที่รองรับคือ:

- `fix_strategy`: strategy ที่ผู้ใช้เลือก ต้องตรงกับ `--strategy` หากระบุ
- `component_origin`: แหล่งกำเนิด component เช่น `OS_PACKAGE`
- `fix_source`: แหล่ง fix เช่น `PACKAGE_REPOSITORY`
- `fix_selection_policy`: นโยบายเลือก candidate เช่น `MINIMUM_FIXED`

ค่าที่ไม่ได้ระบุเป็น `UNSPECIFIED` ตรวจ effective controls ใน `readiness.json` และ prompt ก่อนนำไปใช้ ควรกำหนดเฉพาะค่าที่ทราบจริงและตรงกับ strategy นโยบาย `MINIMUM_FIXED` เป็นคำสั่งในการเลือก ไม่ใช่การรับประกันว่า validator ได้พิสูจน์ candidate ที่ต่ำที่สุดแล้ว

ปรับการสร้าง prompt ด้วย `--config /path/to/config.json` ตัวอย่างไฟล์ config ขั้นต่ำ:

```json
{
  "max_prompt_chars": 64000,
  "max_output_chars": 16000
}
```

`--strategy` เป็นค่าที่ CLI กำหนดให้ config และ `--objective` หากส่งมาจะ override objective ในไฟล์ ค่า objective ที่รองรับคือ `PATCH_COMMAND_GENERATION` (ค่าเริ่มต้น), `PATCH_PROPOSAL`, `CANDIDATE_ANALYSIS` คู่มือนี้เน้นค่าเริ่มต้น สำหรับข้อจำกัดและ field อื่นให้ดู `standalone_patch_assist/config/prompt_config.py`; อย่าสับสนระหว่าง config ของ generator กับ response schema ของ LLM

## 5. ส่ง prompt และอ่านคำตอบ LLM

ส่งเนื้อหา `final_prompt.txt` ทั้งหมดให้ LLM ผ่านช่องทางที่องค์กรอนุญาต ตรวจข้อมูลที่อาจอ่อนไหวก่อนส่งออก ระบบ standalone ไม่ส่ง prompt ให้ model โดยอัตโนมัติ

สำหรับ contract `standalone.patch-response/v4` คำตอบที่เสนอ script มี **สอง fenced blocks** ต่อกัน: block แรกเป็น `json` metadata และ block ที่สองเป็น script ดิบ ไม่ต้อง escape script ให้อยู่ใน JSON ส่วนคำตอบที่ไม่มี script ให้ส่งเฉพาะ metadata block

ตัวอย่างด้านล่างเป็น **ข้อมูลสมมติสำหรับอธิบายรูปแบบเท่านั้น** ไม่ใช่ผลจาก model หรือคำแนะนำให้รัน `E01` ต้องแทนด้วย reference ID ที่มีจริงใน prompt ของงานนั้น:

````text
```json
{
  "status": "CONDITIONAL_PATCH_GENERATION",
  "target": "image:1",
  "cve": "CVE-2020-0001",
  "strategy": "PACKAGE_CHANGE",
  "components": ["example"],
  "candidate": {"identity": "example", "version": "2", "source": "test"},
  "language": "POSIX_SH",
  "context": "TARGET_CONTAINER",
  "reason": "Candidate selected from supplied evidence.",
  "evidence": ["E01"],
  "requirements": ["Selected package must be available to the target."]
}
```
```sh
set -e
apt-get update
apt-get install example=2
```
````

สถานะที่รองรับ:

- `PATCH_GENERATION`: เสนอ candidate และ script
- `CONDITIONAL_PATCH_GENERATION`: เสนอ candidate และ script พร้อม `requirements` อย่างน้อยหนึ่งข้อ
- `INFORMATION_REQUIRED`: หลักฐานไม่พอ ให้เหตุผลและข้อมูลที่ต้องการ โดยไม่มี candidate หรือ script
- `NO_APPLICABLE_FIX`: ไม่พบ fix ที่ใช้ได้ตามข้อมูลที่มี โดยไม่มี candidate หรือ script

ใน v4 `reason` จำกัดไม่เกินสามประโยค ส่วน `evidence` ต้องเป็น ID ตรงกับที่ prompt ให้มา ไม่ใช่ข้อความอธิบายหลักฐาน รายการ `requirements` ใช้ระบุเงื่อนไขที่ยังต้องจัดการ ไม่ใช่คำสั่ง discovery เพิ่มใน script ภาษาและ execution context ต้องอยู่ในค่าที่ schema ของ strategy นั้นอนุญาต

สคริปต์ควรมีเฉพาะการแก้ไขที่จำเป็นและส่งต่อสถานะความสำเร็จหรือผิดพลาดของคำสั่ง เช่น `set -e` สำหรับ shell; exit code 0 เพียงอย่างเดียวไม่ได้ยืนยันว่าช่องโหว่หายแล้ว

## 6. ตรวจคำตอบผ่าน Python API

CLI `validate` ตรวจ **EvidenceBundle** ไม่ใช่คำตอบ LLM การตรวจคำตอบใช้ `parse_compact_response` และ `validate_response` ผ่าน Python โดยใช้ contract ที่ได้จากการ compose ด้วย bundle, config และ controls ชุดเดียวกับ prompt ที่ส่งไป

บันทึกคำตอบ LLM ดิบทั้ง blocks ลง `/tmp/patch-assist-response.txt` แล้วใช้ตัวอย่างนี้สำหรับ prompt B01 จากข้อ 3:

```bash
./.venv/bin/python - <<'PY'
import json
from pathlib import Path

from standalone_patch_assist.config import PromptConfig
from standalone_patch_assist.pipeline import compose_validated_bundle
from standalone_patch_assist.response_contracts import parse_compact_response, validate_response

bundle = json.loads(Path(
    'standalone_patch_assist/artifacts/ec-fix-01/B01_PACKAGE_CHANGE/evidence_bundle.json'
).read_text(encoding='utf-8'))
controls = {
    'fix_strategy': 'PACKAGE_CHANGE',
    'component_origin': 'OS_PACKAGE',
    'fix_source': 'PACKAGE_REPOSITORY',
    'fix_selection_policy': 'MINIMUM_FIXED',
}
generated = compose_validated_bundle(bundle, PromptConfig(strategy='PACKAGE_CHANGE'), controls)
contract = generated.formatted['contract_config']
response = parse_compact_response(Path('/tmp/patch-assist-response.txt').read_text(encoding='utf-8'))
result = validate_response(response, contract)
print('valid:', result.valid)
print('policy_assessment:', result.policy_assessment)
print('errors:', result.errors)
PY
```

หากใช้ bundle, config หรือ controls คนละชุด ต้องเปลี่ยนตัวอย่างให้ตรงกับตอน generate เพราะ contract มี trusted target, CVE, component และ evidence references ของงานนั้น Parser รับเฉพาะ JSON fenced block และ script block เสริมตามรูปแบบที่กำหนด; ข้อความเกริ่นหรือ block ส่วนเกินอาจทำให้ parse ไม่ผ่าน

ผล `VIOLATED` หมายถึงมีข้อขัดแย้งหรือไม่ผ่านข้อกำหนดที่ตรวจได้ ส่วน `MANUAL_REVIEW` หมายถึง validator ไม่สามารถตัดสินรูปแบบนั้นได้อย่างมั่นใจ เช่น คำสั่งที่ recognizer ไม่รู้จัก หรือ control flow บางแบบ ไม่ควรตีความว่าอนุมัติให้รัน ทั้งนี้ validator ตรวจ syntax shell ด้วย shell ในโหมด parse เท่านั้น ไม่รัน script

## 7. เริ่มจาก Trivy report ที่มีอยู่

หากยังไม่มี bundle CLI มี `collect` และ `run` โดย `run` ทำ collection ตามด้วย generation:

```bash
./.venv/bin/python -m standalone_patch_assist.cli run \
  --image 'example-image:tag' \
  --trivy-report /path/to/existing-trivy-report.json \
  --finding CVE-2020-0001 \
  --strategy PACKAGE_CHANGE \
  --output-dir /tmp/patch-assist-new
```

ค่าข้างต้นเป็น placeholder ต้องแทนด้วย image identity, report และ CVE จริง คำสั่งนี้ใช้ report ที่มีอยู่ ไม่ใช่คำสั่งสแกนใหม่ `--image` รับ image reference หรือ path ของ JSON identity และสามารถส่ง `--finding` หรือ `--supporting-evidence` ซ้ำได้ ตรวจรายละเอียดด้วย `run --help` ก่อนใช้ การมี report เพียงอย่างเดียวอาจไม่เพียงพอให้เลือก candidate หรือสร้าง script

## 8. ปัญหาที่พบบ่อย

| อาการ | ตรวจสอบ |
| --- | --- |
| `invalid EvidenceBundle` | ใช้ bundle จาก Collector ที่ถูกต้องและตรวจ error path; อย่าสร้างข้อเท็จจริงเติมเอง |
| `invalid PromptConfig` หรือ strategy ไม่ตรง | ตรวจชื่อ key, ค่าที่อนุญาต และให้ `fix_strategy` ตรง `--strategy` |
| `INFORMATION_REQUIRED` | อ่าน missing/conflicts และจัดหาหลักฐานเพิ่มเติม ไม่บังคับให้พร้อม |
| parse คำตอบไม่ผ่าน | ตรวจ fenced `json` block และ script block แยกกัน; non-executable ต้องไม่มี script |
| `invalid evidence reference` | ใช้เฉพาะ reference ID จริงจาก prompt และ contract ชุดเดียวกัน |
| `MANUAL_REVIEW` | ให้ผู้เชี่ยวชาญตรวจรูปแบบที่ validator ไม่รู้จักและ failure propagation |
| prompt ยาวเกิน limit | ตรวจ config และขนาดหลักฐาน; ขีดจำกัด `max_prompt_chars` รองรับสูงสุด 64,000 ตาม config ปัจจุบัน |

ภาพอ้างอิงของ prompt ที่สร้างแล้วอยู่ใน `standalone_patch_assist/artifacts/direct-remediation-v4/` แยก B01, B02 และ B03 ใช้ตรวจตัวอย่างได้โดยไม่เขียนทับไฟล์เหล่านั้น ระบบไม่พิสูจน์ความถูกต้องของ candidate หรือพฤติกรรมทุกแบบของ script และยังต้องให้มนุษย์ตรวจ การ execute ในสภาพแวดล้อมที่เหมาะสม และการตรวจช่องโหว่หลังแก้ไขเป็นขั้นตอนแยกต่างหาก
