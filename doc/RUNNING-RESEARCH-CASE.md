# คู่มือรัน Research Case สำหรับผู้เริ่มต้น

เอกสารนี้อธิบายตั้งแต่เลือก input ไปจนถึงอ่านผลของโปรไฟล์และบันทึกการทดลอง โดยใช้ ENV-01 เป็นตัวอย่าง คำว่า “เคส” ในที่นี้หมายถึงเป้าหมายหนึ่งรายการ เช่น image หนึ่งตัวกับ vulnerability ที่ต้องการตรวจ

## คำสำคัญก่อนเริ่ม

- **Trivy report**: รายงานจากการสแกน image มี OS, package, installed version, CVE และบางครั้งมี fixed version
- **EvidenceBundle**: หลักฐานที่ Collector รวบรวมและผูก provenance เข้าด้วยกัน ใช้เป็น input ให้โปรไฟล์
- **Profile Decision**: แต่ละโปรไฟล์ตัดสินจากกฎวิจัยของตัวเองว่าจะเลือกกลยุทธ์หรือขาดหลักฐานอะไร
- **Final Prompt**: ข้อความที่ Composer สร้างให้ส่งต่อไปใช้กับ LLM การมี prompt ไม่ได้แปลว่า patch สำเร็จ
- **Replay**: นำ EvidenceBundle ที่มีอยู่แล้วมารัน Decision/Composer ใหม่ ไม่ได้สแกนหรือเก็บหลักฐานใหม่
- **Universal**: สร้าง prompt ด้วย readiness แบบไม่เลือก Profile Decision Rule

## เครื่องมือและ input ของ ENV-01

รันคำสั่งจาก root ของ repository ด้วย `.venv` ที่ติดตั้ง dependencies แล้ว สำหรับการสแกนที่ใช้ในตัวอย่าง Trivy ทำงานใน Docker container `kalama-workbench-modern` และ image คือ `vulhub/tomcat:8.5.19`:

```sh
docker image inspect vulhub/tomcat:8.5.19
docker exec kalama-workbench-modern trivy --version
```

ENV-01 มี artifacts จาก fresh scan และ collection อยู่แล้ว:

- Trivy report: `artifacts/fresh_rescan_env01_20261223T020130Z/scan/trivy_report.json`
- EvidenceBundle: `artifacts/fresh_rescan_env01_20261223T020130Z/collection_live/evidence_bundle.json`
- Image identity และ acquisition policy: `artifacts/fresh_rescan_env01_20261223T020130Z/image_identity.json`, `policy.json`, `limits.json`
- Controls ที่ใช้กับ replay ล่าสุด: `artifacts/pilot10_env04_20261223T050815Z/controls/<profile>.json`

Bundle นี้มี `CVE-2021-2163`, package `openjdk-8-jre-headless`, installed version `8u141-b15-1~deb9u1` และ candidate `8u332-ga-1~deb9u1`. Scan/Bundle นี้เป็นหลักฐานของรอบที่ระบุใน path เท่านั้น

## วิธีที่ 1: Replay ด้วย EvidenceBundle ที่มีอยู่

เริ่มจากตรวจ Bundle ก่อน:

```sh
./.venv/bin/python -m standalone_patch_assist.cli validate \
  --bundle artifacts/fresh_rescan_env01_20261223T020130Z/collection_live/evidence_bundle.json
```

จากนั้นรันโปรไฟล์แยกทีละตัว ตัวอย่าง VIPER:

```sh
./.venv/bin/python -m standalone_patch_assist.cli profile-generate \
  --bundle artifacts/fresh_rescan_env01_20261223T020130Z/collection_live/evidence_bundle.json \
  --profile viper \
  --controls artifacts/pilot10_env04_20261223T050815Z/controls/viper.json \
  --output-dir artifacts/fresh_rescan_env01_20261223T020130Z/profiles/viper
```

ค่า `--profile` ที่รองรับคือ `viper`, `self_patch`, `fixing_outside_the_box`, `ponta`, `death_is_not_the_end`. เปลี่ยน `--profile`, controls และ output directory ให้ตรงกับชื่อโปรไฟล์ทุกครั้ง

Universal ใช้คำสั่ง `generate` แยกจาก Profile Decision:

```sh
./.venv/bin/python -m standalone_patch_assist.cli generate \
  --strategy UNIVERSAL_STRATEGY \
  --bundle artifacts/fresh_rescan_env01_20261223T020130Z/collection_live/evidence_bundle.json \
  --output-dir artifacts/fresh_rescan_env01_20261223T020130Z/profiles/universal
```

### ถ้าต้องเขียนผลทับตำแหน่งเดิม

`profile-generate` ไม่เขียนทับ output directory ที่ยังมีไฟล์อยู่ จะคืน exit code `2`. หากตั้งใจ replay ทับตำแหน่งเดิม ให้ลบเฉพาะโฟลเดอร์ของโปรไฟล์ที่จะรันใหม่ก่อน คำสั่งต่อไปนี้มี guard: จะลบเฉพาะ directory ใต้ `profiles/` ที่มี `final_prompt.txt` อยู่ และใช้รายชื่อโปรไฟล์ที่ระบุเท่านั้น

```sh
python3 - <<'PY'
from pathlib import Path
import shutil

profiles = Path("artifacts/fresh_rescan_env01_20261223T020130Z/profiles")
for name in ("viper", "self_patch", "fixing_outside_the_box", "universal"):
    output = profiles / name
    if output.is_dir() and (output / "final_prompt.txt").is_file():
        shutil.rmtree(output)
PY
```

จากนั้นรันคำสั่ง replay ของโปรไฟล์เหล่านั้นซ้ำด้วย output path เดิม ส่วน Ponta/Death ที่ไม่มี prompt เดิมก็ลบโฟลเดอร์โปรไฟล์ได้ หากต้องการสร้าง Decision artifacts ใหม่ตามที่เคยทำใน replay ล่าสุด

**อย่าลบ `collection_live/` หรือ EvidenceBundle** เพื่อเคลียร์ output ของโปรไฟล์ เพราะนั่นคือ input หลักฐาน ไม่ใช่ผล Composer

## วิธีที่ 2: สแกนและเก็บหลักฐานใหม่

เมื่อเปลี่ยน image หรืออยากได้ผล scan ใหม่ ให้สร้าง directory run ใหม่แทนการเขียนทับ artifacts เก่า แล้วรัน Trivy โดยใช้ options แบบ offline ตามตัวอย่างที่เคยใช้:

```sh
RUN=artifacts/env01-new-run
mkdir -p "$RUN/scan"
docker exec kalama-workbench-modern trivy image \
  --skip-db-update --skip-java-db-update --offline-scan \
  --disable-telemetry --skip-version-check --scanners vuln \
  --format json vulhub/tomcat:8.5.19 \
  > "$RUN/scan/trivy_report.json" \
  2> "$RUN/scan/trivy_stderr.log"
printf '%s\n' "$?" > "$RUN/scan/exit_code.txt"
```

ก่อนใช้ report ให้เปิดดูว่า `ArtifactName`, OS, architecture, CVE และ package ที่เลือกตรงกับเคสจริงหรือไม่ อย่าเลือก finding จาก fixed version อย่างเดียว

จากนั้นเตรียม `image_identity.json`, `policy.json` และ `limits.json` ให้ตรงกับ image จริงและนโยบาย acquisition ที่อนุญาต แล้วเรียก Collector:

```sh
./.venv/bin/python -m standalone_patch_assist.cli collect \
  --image "$RUN/image_identity.json" \
  --trivy-report "$RUN/scan/trivy_report.json" \
  --finding CVE-2021-2163 \
  --policy "$RUN/policy.json" \
  --limits "$RUN/limits.json" \
  --output-dir "$RUN/collection"
```

`--finding` เลือก CVE ที่ต้องการตรวจ ส่วน `policy.json` ระบุ provider/แหล่งข้อมูลที่อนุญาต และ `limits.json` จำกัด network/resource usage ตรวจ exit code และ `collection/evidence_bundle.json` ทุกครั้ง ค่า `COLLECTED` หรือ `PARTIAL` อย่างเดียวไม่ได้รับรองว่าหลักฐานครบ ต้อง validate Bundle และตรวจ relations, warnings, missing evidence กับ provenance ด้วย

ตรวจ Bundle ใหม่ก่อน replay:

```sh
./.venv/bin/python -m standalone_patch_assist.cli validate \
  --bundle "$RUN/collection/evidence_bundle.json" \
  --output "$RUN/validation.json"
```

จากนั้น replay โดยเปลี่ยน `--bundle` เป็น `$RUN/collection/evidence_bundle.json` และ `--output-dir` เป็น `$RUN/profiles/<profile>` ทุกครั้ง

## วิธีอ่านผล

ในแต่ละ output directory ดูไฟล์เหล่านี้:

- `decision_result.json`: status, strategy, reason, missing requirements และ evidence references
- `readiness.json`: prompt readiness แยกจาก execution readiness
- `final_prompt.txt`: มีอยู่เมื่อ prompt ถูกสร้างจริง
- `decision_manifest.json`: metadata/hash สำหรับตรวจความทำซ้ำ
- `*.stdout.json` และ `*.stderr.log`: สรุป CLI และ error output ถ้า wrapper บันทึกไว้

อย่าสรุปว่าโปรไฟล์ “ผ่าน” จาก exit code `0` อย่างเดียว: `INSUFFICIENT_EVIDENCE` ก็เป็นผล Decision ที่ถูกต้องและคำสั่งอาจ exit `0`. ใช้ status ใน `decision_result.json` และตรวจว่ามี `final_prompt.txt` จริงหรือไม่

## บันทึกผลทดลอง

บันทึกอย่างน้อย:

1. Case ID, image reference/digest, CVE และเวลาหรือ run ID
2. Trivy report path/hash และ CVE/package/version ที่เลือก
3. EvidenceBundle path/hash, validation, collection status และจำนวน observations/provider results
4. Relations ที่ Verified พร้อม predicate, method และ evidence references
5. Decision/status/strategy/reason/missing evidence ของทั้งห้าโปรไฟล์
6. Universal readiness แยกจาก profile decisions
7. Prompt path/hash เฉพาะเมื่อไฟล์ prompt มีจริง
8. Exit code ของแต่ละคำสั่ง, รวมถึง LLM/patch/after-scan ว่ารันหรือไม่

สำหรับ pilot-10 ให้อัปเดต case ID ที่รันจริงใน `research/ROUND-01/pilot-10/recording/experiment.json` และ `matrix.json`; อัปเดต CSV ถ้าใช้สรุปแบบตาราง และแก้ `case_inputs.json` เมื่อข้อมูลตัวเคสเปลี่ยนจริง อย่าเขียน `LLM response`, patch success หรือ after-scan หากไม่ได้รันขั้นตอนนั้น

## ผล ENV-01 ที่บันทึกล่าสุด

Replay ล่าสุดใช้ Bundle `af96cc33-c7d1-4021-901d-047273488299` และเขียนผลในตำแหน่งเดิมของโปรไฟล์:

| โปรไฟล์ | ผลล่าสุด | กลยุทธ์ | Prompt |
|---|---|---|---|
| VIPER | `SELECTED` | `PACKAGE_CHANGE` | มี |
| Self-Patch | `SELECTED` | `TARGETED_OS_PACKAGE` | มี |
| FOB | `INSUFFICIENT_EVIDENCE` | `FOB-31` | ไม่มี |
| Ponta | `INSUFFICIENT_EVIDENCE` | `UPDATE_SUITABILITY` | ไม่มี |
| Death Is Not the End | `INSUFFICIENT_EVIDENCE` | `IMPLICIT_UPDATE` | ไม่มี |
| Universal | `READY` | `UNIVERSAL_STRATEGY` | มี |

มี 3 prompts, ทุกคำสั่ง replay exit code `0`. VIPER ยังบันทึกว่า APT/repository transaction evidence ขาด; FOB ยังขาดหลักฐานที่ rule `FOB-31` ต้องการ; Ponta ขาด dependency manifest/source control; Death ขาดหลักฐานสำหรับ `IMPLICIT_UPDATE`. ไม่มี LLM, patch หรือ after-scan ในรอบนี้

รายละเอียดรอบล่าสุด: `artifacts/fresh_rescan_env01_20261223T020130Z/replay_overwrite_summary.json` และ `replay_overwrite_manifest.json`.

## ใช้ขั้นตอนกับเคสอื่นในชุด pilot-10

ตารางเคสทั้งหมดอยู่ใน `research/ROUND-01/pilot-10/case_inputs.json`. ค่า `preparation_status` บอกว่าพร้อมแค่ไหน แต่ไม่ใช่ผล replay. แต่ละเคสต้องมี image ที่ตรวจสอบได้, CVE ที่พบจาก Trivy รอบนั้น, image identity, policy, limits และ controls ก่อนจะ collect/replay. เคสที่ไม่มี `selected_cve` ให้ดู Trivy report ก่อนและเลือก CVE ที่มีจริง ห้ามยืม CVE หรือ Bundle จากเคสอื่น

### ขั้นตอนย่อที่ทำซ้ำได้ต่อหนึ่ง case

1. เปิดแถว case ID ใน `case_inputs.json`; จด image reference และ provenance.
2. ตรวจ image ด้วย `docker image inspect`. ถ้าไม่มี image local ให้หยุดและจัดการแหล่ง image ตาม provenance ของเคสนั้นก่อน.
3. สร้าง run directory ใหม่ทุกครั้ง:

```sh
CASE=ENV-04
RUN="artifacts/replay-${CASE}-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$RUN/scan" "$RUN/profiles"
```

4. สแกน `<IMAGE_REFERENCE>` ด้วยคำสั่ง Trivy ในส่วน “สแกน image ใหม่”. ตรวจ OS/architecture และเลือก CVE/package จาก report จริง.
5. เตรียม `$RUN/image_identity.json`, `$RUN/policy.json`, `$RUN/limits.json` และ `$RUN/controls/<profile>.json` ให้เข้ากับ target. Policy ต้องระบุเฉพาะ repository/advisory hosts ที่อนุญาตและตรงกับ distribution/release/architecture. ถ้าหา package database ใน image ได้ ให้อ้างไฟล์ที่ได้มาจาก image นั้นพร้อม provenance; ห้ามใช้ rootfs ของอีกเคส.
6. รัน `collect` และ `validate` ตามตัวอย่างข้างบน. ถ้า validation ไม่ผ่านหรือ Bundle บอก relation/provider gap ให้เก็บ blocker แล้วอย่าฝืน replay ให้ผ่าน.
7. รัน `profile-generate` ทั้ง 5 โปรไฟล์และ `generate --strategy UNIVERSAL_STRATEGY` โดยเปลี่ยน Bundle/output path เป็นของ `$RUN`. ใช้ controls ที่ตรงกับแต่ละ profile.
8. อ่าน status/readiness จาก output จริง แล้วบันทึกผลลง `recording/experiment.json` และ `matrix.json` ใต้ case ID เดียวกัน. เก็บ scan, Bundle, logs, prompts, hashes, exit codes ไว้ใน `$RUN`.

### Controls และ provider gaps

Controls ใน output ของ replay ก่อนหน้ามีไว้ช่วยทำซ้ำการทดลองเดิม ไม่ได้แปลว่าเหมาะกับทุก case. ใช้ controls จากนิยามเดียวกันและระบุไว้กับการทดลอง; ถ้าไม่มี controls ให้บันทึกว่า unset/blocked ตาม CLI ไม่สร้างค่าแทนเอง. Collector ที่มีอยู่รองรับ Debian acquisition path ที่ทดสอบใน ENV-01/ENV-04; ecosystem หรือ repository provider อื่นอาจยังไม่มี. เมื่อ provider ไม่รองรับ ให้เก็บ Bundle status, warning และ missing evidence เป็นผล ไม่เปลี่ยนแหล่งให้ผ่านโดยไม่ตรวจ.

### สถานะคู่มือ

คู่มือนี้ให้ขั้นตอนทำซ้ำต่อ case แต่ repository ยังไม่มี one-command runner ที่อ่านทั้ง 10 แถวแล้วตั้ง policy/CVE/controls ให้อัตโนมัติได้อย่างถูกต้อง. หลายแถวยังไม่มี CVE หรือ Bundle ที่ยืนยันจาก scan ใหม่ จึงต้องทำขั้นตอนเตรียม case ทีละรายการ. ผล ENV-01 ที่บันทึกด้านบนเป็นตัวอย่างผลล่าสุด; อย่านำไปใส่ให้เคสอื่น.

## แบบฟอร์มรับผลจากคนรัน: ต้องส่งอะไรมา

ก่อนกรอกไฟล์บันทึก ขอให้คนรันส่ง artifacts ต่อไปนี้ (ส่ง path ก็ได้ ถ้าอยู่ใน workspace เดียวกัน):

1. `case_id` และ `run_id` ที่ไม่ซ้ำ
2. image reference และ digest/image ID
3. Trivy report JSON กับ scan exit code
4. คำสั่ง/ไฟล์ policy และ limits ที่ใช้กับ Collector, collection stdout/stderr, exit code และ EvidenceBundle JSON
5. validation JSON
6. ต่อ profile: controls JSON, `decision_result.json`, `readiness.json` ถ้ามี, `final_prompt.txt` ถ้ามี และ CLI exit code
7. ถ้าเรียก OpenCode/LLM: prompt path/hash, input ที่ส่ง, response เต็ม, stderr และ exit code
8. ถ้ารัน patch: script ที่ใช้, patch log/exit code, before scan, after scan และ after-scan exit code

ถ้าไม่มี artifact ให้กรอก `null` หรือ `NOT_RUN` ตามชนิด field; อย่าเดา status จากคำบอกเล่าอย่างเดียว ถ้ามีเพียงคำบอกเล่า ให้บันทึกเป็น note พร้อมระบุว่า source เป็น `user_reported` จนกว่าจะตรวจ log/JSON ได้

## กรอกไฟล์ไหนและช่องไหน

### `recording/llm_response.json`

เพิ่มข้อมูล response เฉพาะเมื่อมีการเรียก OpenCode/LLM จริง:

- ระดับบนสุด: `latest_opencode_run_id`, `latest_opencode_execution_status`
- เพิ่มหนึ่ง object ต่อ profile ใน `latest_opencode_responses`
- กรอก `profile_id`, `response_source`, `opencode_command`, `opencode_exit_code`, `prompt_artifact`, `prompt_sha256`, `opencode_input_artifact`, `opencode_input_sha256`, `response_artifact`, `response_sha256`, `response_status`, `response_text`, `stderr_artifact`, `stderr_sha256`
- ถ้ารัน patch ต่อจาก response ให้กรอก `patch_execution`; ถ้าไม่ได้รัน ให้ใส่ `null`/`NOT_RUN`

ตัวอย่างแบบย่อ (ค่าต้องมาจาก artifacts รอบจริง):

```json
{
  "profile_id": "viper",
  "response_source": "opencode_cli",
  "opencode_command": "opencode run ...",
  "opencode_exit_code": 0,
  "prompt_artifact": "research/ROUND-01/pilot-10/ENV-01/viper/final_prompt.txt",
  "prompt_sha256": "<sha256 ที่คำนวณจากไฟล์>",
  "opencode_input_artifact": "artifacts/<run>/profiles/viper/opencode_input.txt",
  "opencode_input_sha256": "<sha256>",
  "response_artifact": "artifacts/<run>/profiles/viper/opencode_response.txt",
  "response_sha256": "<sha256>",
  "response_status": "RETURNED",
  "response_text": "<response เต็ม หรือ path ไปยัง response ถ้าระบบเก็บแยก>",
  "stderr_artifact": "artifacts/<run>/profiles/viper/opencode_stderr.log",
  "stderr_sha256": "<sha256>",
  "patch_execution": null
}
```

อย่าใช้ `llm_response.json` เพื่อบันทึก Decision อย่างเดียว; ถ้าไม่ได้เรียกโมเดลจริง ให้ response status เป็น `NOT_INVOKED` และไม่สร้างคำตอบแทน

### `recording/experiment.json`

หา object ใน `cases` ที่ `case_id` ตรงกัน แล้วเพิ่ม run ใหม่ใน `latest_run` โดยกรอกอย่างน้อย:

- `run_id`, `bundle_id`, `contract_version`, `collection_status`, `observation_count`
- `verified_relations` เป็นรายการ predicate + evidence references + verification method
- `validation`, `scan_exit_code`, `collection_exit_code`, จำนวน prompts และ flags ว่ารัน LLM/patch หรือไม่
- ใน profile แต่ละตัว: `decision`, `readiness`, `prompt_artifact`, hash, `llm_invoked`, `runtime_patch`
- runtime ที่ทำทีหลังแยกไว้ เช่น `runtime_attempts_latest`; อย่าแก้ความหมายของ replay ก่อนหน้า

### `matrix.json` และ `recording/matrix.csv`

ใน `matrix.json` แก้เฉพาะแถวใน `positions` ที่ `case_id` และ `profile_id` ตรงกัน หนึ่งแถวต่อ profile รวม Universal; อย่าแก้ `historical_positions` เพื่อแทนผลรันใหม่. กรอก `decision_status`, `research_strategy`, `supported_mechanism`, `reason`, `evidence_references`, `missing_requirements`, `pilot_prompt_artifact`, `prompt_sha256`, `response`, `response_validation`, `empirical_verification` และ latest run reference จาก artifacts จริง. `recording/matrix.csv` เป็นสรุปตาราง; อัปเดตสถานะการทดลองเมื่อมี runtime result แต่เก็บรายละเอียด error/path ไว้ใน JSON

## ตัวอย่างค่าจาก ENV-01 runtime ล่าสุด

ค่าพวกนี้เป็นตัวอย่างการ map หลักฐาน ไม่ใช่ค่าคงที่สำหรับเคสอื่น:

- `case_id`: `ENV-01`; OpenCode run ID: `env01-opencode-patch-attempt-20261223`
- OpenCode response: exit `0` ทั้ง VIPER, Self-Patch, Universal
- patch: exit `100` ทั้งสาม; after-scan exit `0` ทั้งสาม
- after-scan พบ `CVE-2021-2163`, package `openjdk-8-jre-headless`, installed version `8u141-b15-1~deb9u1` ทุกตัว
- failure: VIPER/Universal ถูก APT ปฏิเสธแพ็กเกจที่ยืนยันลายเซ็นไม่ได้; Self-Patch พบ `EXPKEYSIG`/`NO_PUBKEY` และ source `404`
- response เต็มและ log อ้างจากไฟล์ใน `artifacts/fresh_rescan_env01_20261223T020130Z/profiles/` กับ `profiles/patch_runs/`

บันทึกนี้แยกการเรียก OpenCode ที่คืน proposal ออกจาก patch ที่รันจริง: OpenCode exit `0` ไม่ได้แปลว่า patch สำเร็จ และ after-scan ที่ยังพบ CVE คือผล remediation failure ไม่ใช่ผล scan failure

## คำสั่งงานสำหรับเอเจนต์: รัน pilot-10 ต่อเนื่อง

**ขอบเขต active ปัจจุบัน (อัปเดต 2026-12-23):** รัน `viper`, `self_patch`, `fixing_outside_the_box` และ Universal แยกผ่าน `generate --strategy UNIVERSAL_STRATEGY`. Ponta และ Death เป็น `REFERENCE_ONLY` และไม่อยู่ใน active profile comparison; Zero-Shot เป็น emergency direct generator แยก ไม่ใช่ Universal หรือ Research Profile. ขอบเขตนี้แทนรายการห้าโปรไฟล์/ตารางหกคอลัมน์ที่ยังอยู่ในคำสั่ง batch ด้านล่างและบันทึกเก่า

คัดลอกส่วนนี้ไปสั่งเอเจนต์ได้ โดยผู้สั่งงานต้องระบุขอบเขตการอนุญาตให้ **สแกนใหม่** และ **รัน patch ในคอนเทนเนอร์ทดลอง** ให้ชัดเจนก่อนเริ่ม (ทั้งสองอย่างเป็นการกระทำที่ `AGENTS.md` กำหนดให้อนุมัติแยกจากการอ่านไฟล์). การวนซ้ำหมายถึงทำ workflow เดียวกันจนครบ 10 **case IDs** ไม่ใช่ให้โมเดลลองแก้คำสั่งซ้ำจนได้ผลผ่าน

สำหรับ batch นี้ให้ใช้ run directory ใหม่เสมอ; **อย่าใช้** ขั้นตอนลบ output เพื่อเขียนทับในหัวข้อ “ถ้าต้องเขียนผลทับตำแหน่งเดิม” ข้างบน

> ทำงานใน `/home/distorion/kalama-labs-area/new-idea-kalama` เพื่อทดลอง `research/ROUND-01/pilot-10/case_inputs.json` ให้ครบ 10 case IDs: `ENV-01`, `ENV-03`, `ENV-04`, `ENV-07`, `ENV-08`, `ENV-11`, `ENV-13`, `ENV-18`, `ENV-23`, `ENV-27`. อนุญาตให้สแกน Trivy ใหม่เฉพาะ image ทั้งสิบนี้ และรัน patch proposal เฉพาะในคอนเทนเนอร์ทดลองที่สร้างใหม่จาก image ของเคสนั้น ห้ามแตะคอนเทนเนอร์ใช้งานจริง, image ต้นทาง, host filesystem หรือ artifact รอบก่อน. ถ้าขอบเขตนี้ไม่ถูกอนุมัติ ให้ใช้เฉพาะ report/bundle ที่มีอยู่และบันทึก `BLOCKED_AUTHORIZATION` สำหรับขั้นตอนที่ทำไม่ได้; อย่าอ้างว่ารันครบขั้นตอนนั้นแล้ว
>
> อ่าน `doc/RUNNING-RESEARCH-CASE.md` และ `research/ROUND-01/pilot-10/ENV-01/patch-run/README.md` ก่อนรัน. ทำตามลำดับ case ID ข้างต้น สร้าง `run_id` ใหม่และ directory แยกสำหรับแต่ละเคส เก็บ command, stdout, stderr, exit code, UTC timestamp และ SHA-256 ของ input/output สำคัญ. ห้ามเขียนทับหรือลบผลเดิม. ใช้ implementation, CLI, Authority Policy, Research Rules, Composer และ response validator ปัจจุบัน ห้ามแก้กฎหรือแต่งหลักฐานให้ได้ prompt
>
> สำหรับแต่ละเคส: (1) ตรวจ image identity/digest และ provenance ใน `case_inputs.json` เทียบกับ `docker image inspect`; ถ้า image ไม่มี ให้ดึงเฉพาะจากแหล่งที่เคสระบุและได้รับอนุญาต พร้อมบันทึก digest หลังดึง มิฉะนั้นบันทึก blocker แล้วข้ามขั้นตอนที่ต้องใช้ image. (2) เก็บ Trivy report ของ image ที่ตรงกันจากการสแกนใหม่ที่ได้รับอนุญาต หรือระบุชัดว่าใช้ report เดิม; เลือก CVE/package จาก finding ที่มีจริงเท่านั้น. ถ้าไม่มี finding ที่เข้ากับ case ให้บันทึก `NO_MATCHING_FINDING` แล้วไปเคสถัดไป. (3) เตรียม image identity, collection policy, limits และ controls ของเคสนั้นจากแหล่งที่พิสูจน์ได้; policy ต้องจำกัด host/request/time และตรง distribution/release/architecture. รัน `collect`/candidate acquisition แล้ว `validate`; ตรวจ status, warnings, provenance, observations, provider results และ relation ที่ Host Authority ยืนยันจริง. ห้ามถือว่า Trivy `FixedVersion` ยืนยัน availability หรือ compatibility. (4) รัน normal CLI `profile-generate` ทั้งห้าโปรไฟล์ และ `generate --strategy UNIVERSAL_STRATEGY` แยกกันด้วย Bundle เดียวกัน; จด decision, research strategy, execution mechanism, readiness, reason, missing evidence, evidence refs และมี/ไม่มี `final_prompt.txt` ของ **ทุก** โปรไฟล์. CLI exit `0` ไม่เท่ากับ `SELECTED` หรือ `READY`.
>
> เฉพาะโปรไฟล์ที่มี Final Prompt จริงและ readiness ผ่าน ให้ส่ง prompt นั้นไป `opencode run` **หนึ่งครั้งต่อโปรไฟล์ต่อเคส** เพื่อขอข้อเสนอ/คำสั่ง patch โดยห้ามให้ OpenCode ใช้ tools หรือรันคำสั่งเอง. เก็บ prompt ที่ส่ง, response เต็ม, stderr, exit code, model/config ที่ทราบ และเวลา; ตรวจ response กับ `response_schema.json`/response contract ที่มากับ output และตรวจ target, CVE, component, candidate, evidence refs และ script ด้วย validator ที่มีอยู่. ถ้า validator ใช้งานกับ response รูปนั้นไม่ได้ ให้บันทึก `VALIDATION_UNAVAILABLE` และ **ไม่รัน script**. ห้ามถอด script จากข้อความอย่างกำกวม หรือแก้ script/เพิ่ม repository/candidate เอง
>
> เฉพาะ response ที่ผ่าน validation และการตรวจขอบเขตของ script ให้รัน `patch.sh` ในคอนเทนเนอร์ทดลอง **แยกต่อโปรไฟล์** พร้อม timeout/resource limit; บันทึก script ต้นฉบับ, SHA-256, log, exit code และ package state. ห้ามปิด signature verification, ใช้ `--allow-unauthenticated`, เพิ่มแหล่ง package โดยไม่มี provenance, หรือเปลี่ยนไปใช้ host/target อื่น. หาก script แตะ host, ดาวน์โหลด/รันโค้ดจากแหล่งที่ไม่ได้อนุญาต, เปลี่ยนระบบกว้างเกินโจทย์ หรือมีคำสั่งอันตราย ให้บันทึก `PATCH_NOT_EXECUTED` พร้อมเหตุผลและไปโปรไฟล์ถัดไป. หลังรันให้สแกนสภาพหลังคำสั่งเมื่อทำได้ รวมทั้งกรณี patch ล้มเหลว แต่ระบุว่าเป็น **failed-attempt after-scan**; ยืนยันผลจาก exit code, installed version, CVE finding และข้อจำกัดของ scan แยกกัน. ห้ามสรุปว่า patch สำเร็จจาก exit `0` หรือ CVE หายจาก scan อย่างเดียว
>
> เมื่อเคสหนึ่งติดขัด ให้บันทึก **stage ที่หยุด, error จริง, หลักฐาน/path ที่ขาด, สิ่งที่ไม่ได้รัน, เหตุผลที่แต่ละโปรไฟล์ไม่สร้าง prompt หรือไม่รัน/รัน patch ไม่ได้** แล้วไปเคสถัดไป. อย่า retry ด้วย evidence/controls/candidate ใหม่เพื่อบังคับผล; timeout หรือ network error ให้บันทึกตามจริง. หลังแต่ละเคส ให้อัปเดต `recording/experiment.json`, `matrix.json` และ `recording/matrix.csv` ตามโครงสร้างเดิม. เก็บ LLM response ของ run ใหม่เป็น `recording/<case-id>/<run-id>/llm_response.json` แล้วอ้าง path จาก `experiment.json`/`matrix.json`; ไฟล์ `recording/llm_response.json` เดิมผูกกับ ENV-01 ห้ามแปลงเป็นข้อมูลหลายเคสหรือเขียนทับ. เก็บ response เต็มแยกใน run directory ด้วย. ตรวจ JSON parse, case/profile coverage และไฟล์ที่อ้างถึงก่อนเริ่มเคสถัดไป. สรุปตอนจบเป็นตาราง 10 เคส × 6 โปรไฟล์: collection/Authority, decision, readiness, prompt, OpenCode, response validation, patch, after-scan, blocker และ path; แยกจำนวน prompts, patch attempts, patch success และ unverified outcomes. ไม่แต่งค่าที่ไม่ได้รัน

### เกณฑ์บันทึกขั้นต่ำต่อหนึ่งโปรไฟล์

| ขั้นตอน | เมื่อทำได้ | เมื่อทำไม่ได้ |
|---|---|---|
| Decision/Prompt | `decision_result.json`, `readiness.json`, `final_prompt.txt` และ hash | status, rule/reason, missing evidence และ evidence refs; `prompt_artifact: null` |
| OpenCode | input/response/stderr, exit code, response contract และ validation result | `NOT_INVOKED` พร้อมสาเหตุ เช่น ไม่มี prompt หรือ readiness ไม่ผ่าน |
| Patch | script/hash, image/container identity, log, exit code และ package state | `NOT_RUN` พร้อมสาเหตุ เช่น response ผิด schema, script ไม่ปลอดภัย, repository ใช้ไม่ได้ |
| After-scan | report/exit code, version และ CVE ก่อน/หลัง; ระบุว่า patch สำเร็จหรือ failed attempt | `NOT_RUN` หรือ `INCONCLUSIVE` พร้อมสาเหตุ |

บันทึก `null` สำหรับค่าที่ไม่มีหลักฐาน และใช้สถานะ `UNKNOWN`/`CONFLICTED` ตามผลจริง; อย่าใส่ `0` แทน “ไม่ได้รัน”. ดู workflow และผลล้มเหลวของ ENV-01 ใน `research/ROUND-01/pilot-10/ENV-01/patch-run/README.md` เป็นตัวอย่างการแยก OpenCode success ออกจาก patch failure
