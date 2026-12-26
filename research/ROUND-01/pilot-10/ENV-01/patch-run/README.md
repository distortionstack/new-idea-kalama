# ENV-01: คู่มือและบันทึกการรัน Patch Script

เอกสารนี้บันทึก workflow ที่ใช้กับ ENV-01 และกำหนดข้อมูลนำเข้า ขั้นตอนทำงาน และผลลัพธ์เมื่อผู้ใช้สั่งให้รัน patch script ที่สร้างจาก prompt หรือ LLM

## ผลทดลอง ENV-01 ล่าสุด

- Target: `vulhub/tomcat:8.5.19`
- CVE: `CVE-2021-2163`
- Package: `openjdk-8-jre-headless`
- Installed version: `8u141-b15-1~deb9u1`
- Candidate ที่เสนอ: `8u332-ga-1~deb9u1`
- Profiles ที่รัน: VIPER, Self-Patch, Universal
- ทั้งสามคำสั่ง patch จบด้วย exit code `100`: VIPER/Universal พบ `unauthenticated packages`; Self-Patch พบ `EXPKEYSIG`/`NO_PUBKEY` และ source เดิมบางรายการตอบ `404`
- Trivy baseline และ after-scan ของแต่ละ profile สำเร็จ แต่ทุกผลยังรายงาน installed version เดิมและ CVE ยังอยู่
- คอนเทนเนอร์/image ทดลองถูกลบหลังเก็บผล

ไฟล์คำสั่ง, logs, exit code และรายงานสแกนอยู่ที่ `artifacts/fresh_rescan_env01_20261223T020130Z/profiles/patch_runs/`. คำสั่งที่ OpenCode สร้างอยู่ในแต่ละ profile directory เป็น `patch.sh`; response อยู่ที่ `profiles/<profile>/opencode_response.txt`.

## ข้อมูลที่ต้องมี

ผู้ใช้ควรให้หรือชี้ตำแหน่งข้อมูลเหล่านี้:

1. **Target image** เช่น `vulhub/tomcat:8.5.19`
2. **CVE และแพ็กเกจ** ที่จะทดสอบ
3. **Patch script จริง** จาก LLM response หรือ path ของไฟล์ response ที่มี script ไม่ใช่ Final Prompt เปล่า
4. **โปรไฟล์/ชื่อ script** ที่ต้องการทดสอบ เช่น VIPER, Self-Patch, Universal
5. **ขอบเขตการรัน** ว่าให้ทดสอบในคอนเทนเนอร์แยก และให้สแกนก่อน/หลังหรือไม่

ถ้ามีเพียง Final Prompt ให้ใช้ prompt สร้าง response ก่อน ห้ามแต่ง script แทนโปรไฟล์หรือถือว่า prompt เป็นคำสั่ง patch

## ขั้นตอนละเอียด: ส่ง Final Prompt ให้ OpenCode

ทำขั้นตอนนี้แยกทีละโปรไฟล์ที่มี Final Prompt เท่านั้น (ENV-01 ล่าสุดคือ `viper`, `self_patch`, `universal`):

1. อ่าน `run_summary.json` เพื่อดูว่ามี `prompt_artifact` จริงหรือไม่ เลือกเฉพาะโปรไฟล์ที่มี prompt อย่าเรียก prompt ของโปรไฟล์ที่ readiness ไม่ผ่านหรือไม่มีไฟล์
2. ตรวจว่า `opencode` อยู่ใน `PATH` และเช็ค `opencode --version` หากไม่มีให้รายงาน blocker
3. ตั้ง output ไว้ใน directory ของโปรไฟล์เดียวกัน เพื่อไม่ปะปนคำตอบ เช่น:

   ```text
   artifacts/<run-id>/profiles/viper/opencode_input.txt
   artifacts/<run-id>/profiles/viper/opencode_response.txt
   artifacts/<run-id>/profiles/viper/opencode_stderr.log
   ```

4. ทำสำเนา prompt แล้วต่อท้ายคำสั่งให้โมเดลทำตาม response format เดิม ห้ามแก้ evidence หรือ strategy binding ตัวอย่าง:

   ```text
   Follow the response structure above exactly. Do not call tools or execute shell commands.
   Return the complete response, including the JSON metadata block and raw script block when required.
   Do not execute patch, package-manager, exploit, or container commands.
   ```

   เก็บสำเนาที่ต่อท้ายแล้วเป็น `opencode_input.txt` เพื่อให้ตรวจสอบย้อนกลับได้

5. เรียก OpenCode โดยส่งเนื้อหา input เป็น prompt และ redirect คำตอบกับ stderr แยกไฟล์:

   ```sh
   opencode run "$(cat artifacts/<run-id>/profiles/viper/opencode_input.txt)" \
     > artifacts/<run-id>/profiles/viper/opencode_response.txt \
     2> artifacts/<run-id>/profiles/viper/opencode_stderr.log
   printf 'opencode_exit=%s\n' "$?" \
     > artifacts/<run-id>/profiles/viper/opencode_exit_code.txt
   ```

   เปลี่ยน `viper` เป็นชื่อ profile ก่อนรันแต่ละตัว และตรวจ exit code จริงก่อนใช้ผล หาก OpenCode ขอ permission ให้ใช้ tool หรือการรัน shell ให้หยุดการขอนั้นและปรับ prompt ให้ตอบใน output เท่านั้น; ห้ามอนุมัติการ execute patch ผ่าน OpenCode

6. อ่าน `opencode_response.txt` ให้ครบ ตรวจว่า target, CVE, component, candidate และ source ตรงกับ evidence/prompt หรือไม่ และตรวจว่ามี JSON block กับ script block ตาม schema หรือไม่ อย่าใช้ข้อความแจ้งว่า “บันทึกแล้ว” แทนเนื้อหา response
7. คัดลอกเฉพาะ raw script ที่ได้เป็น `patch.sh` ใน profile directory โดยรักษาคำสั่งตาม response ทุกบรรทัด ตรวจ syntax/ขอบเขตแบบอ่านอย่างเดียวก่อนรัน
8. หาก response ไม่มี script, JSON/response ไม่ครบ หรือ target/candidate ไม่ตรง ให้หยุด profile นั้นและรายงานปัญหา ห้ามแต่งคำสั่งเติมเอง

## ขั้นตอนทำงาน: รันและสแกน

1. ยืนยัน target image, CVE, candidate, package manager และ script จริงก่อนเริ่ม
2. ตรวจว่า image มีในเครื่องและ Docker ใช้งานได้
3. สร้างโฟลเดอร์ผลแยก run/profile เก็บ prompt, response, `patch.sh`, log และ exit code
4. ถ้าขอผลสแกน ให้สแกน image ต้นทางด้วย Trivy และเก็บ JSON baseline
5. สร้างคอนเทนเนอร์ใหม่จาก target image เดิมสำหรับแต่ละ profile ห้ามใช้คอนเทนเนอร์ที่ผู้ใช้ใช้งานอยู่
6. รัน script ตาม response โดยไม่แก้ความหมาย ไม่เปลี่ยน repository/candidate และไม่ข้าม signature หรือ validation
7. เก็บ stdout/stderr และ exit code แยก profile ตรวจ installed package version หลังคำสั่งเมื่อทำได้
8. ถ้าคำสั่งสำเร็จ ให้สร้าง image ชั่วคราวแล้วสแกนหลัง patch
9. ถ้าคำสั่งล้มเหลว อาจสแกนสภาพหลังคำสั่งเพื่อดูว่า finding ยังอยู่ ต้องเรียกว่า after-scan หลังคำสั่งล้มเหลว ไม่ใช่ patched image scan
10. ลบคอนเทนเนอร์และ image ชั่วคราวหลังเก็บรายงาน เว้นแต่ผู้ใช้ขอให้เก็บไว้

## ข้อห้ามระหว่างทดสอบ

- ห้ามรัน exploit หรือเปลี่ยนไปทดสอบ CVE อื่น
- ห้ามใช้ `--allow-unauthenticated`, ปิด signature/GPG validation, หรือผ่อน security checks เพื่อให้ install ผ่าน
- ห้ามเปลี่ยน repository, candidate, package version หรือ patch script โดยไม่บอกผู้ใช้ก่อน
- ห้ามรายงานว่า patch สำเร็จจาก exit code อย่างเดียว ต้องตรวจ installed version และสแกนหลัง patch
- ถ้า patch เปลี่ยน sources หรือทำการเปลี่ยนระบบกว้างกว่าที่คาด ให้ทำเฉพาะในคอนเทนเนอร์ทิ้งแยก และเปิดเผยในรายงาน

## สิ่งที่ต้องส่งกลับ

รายงานควรบอก:

- target image และ CVE/package ที่ทดสอบ
- ชื่อ profile และชื่อคอนเทนเนอร์ที่ใช้; ระบุด้วยว่าคอนเทนเนอร์ยังอยู่หรือถูกลบแล้ว
- คำสั่งที่รันจริง หรือ path ไปยังสำเนา script
- exit code และเหตุผลที่ติดตั้งสำเร็จ/ล้มเหลว
- installed package version หลังรัน ถ้าตรวจได้
- ผล baseline และ after-scan รวมจำนวน/สถานะ finding ที่เกี่ยวข้อง
- บอกให้ชัดว่า after-scan มาจาก patched image หรือคอนเทนเนอร์ที่ patch ล้มเหลว
- path ของ logs, JSON scan reports และ summary
- blocker หรือข้อจำกัดที่ยังเหลือ

## โครงสร้างไฟล์แนะนำ

```text
artifacts/<run-id>/profiles/patch_runs/
  <profile>/
    patch.sh
    patch.log
    exit_code
    package_state.txt
    after_scan.json
  before_scan.json
  summary.json
```

หากคำสั่งล้มเหลวก่อน install ไม่จำเป็นต้องสร้าง `package_state.txt` ถ้าตรวจไม่ได้ ให้ระบุเหตุผลใน summary แทน

## ความหมายของผล

- **Patch success:** script exit `0`, installed package version ตรง candidate, และ after-scan ไม่พบ finding ที่แก้ไขแล้วตามเกณฑ์ scanner
- **Patch failed:** script exit non-zero หรือ installed version ไม่ตรง candidate
- **Scan inconclusive:** scanner ล้มเหลว, report หาย, หรือมีข้อจำกัดเรื่องฐานข้อมูล/OS support
- การไม่พบ CVE ใน after-scan เพียงอย่างเดียวไม่พิสูจน์ว่าแอปทำงานถูกต้อง ต้องรายงานขอบเขตการตรวจให้ตรงกับสิ่งที่รันจริง

## ใช้เป็นตัวอย่างสำหรับการรัน pilot-10 ยาวครั้งเดียว

คำสั่งงานที่คัดลอกไปให้เอเจนต์อยู่ใน [`doc/RUNNING-RESEARCH-CASE.md`](../../../../../doc/RUNNING-RESEARCH-CASE.md) หัวข้อ “คำสั่งงานสำหรับเอเจนต์: รัน pilot-10 ต่อเนื่อง”. README นี้เป็น **ตัวอย่าง ENV-01** ไม่ใช่ไฟล์ผลของทุกเคส และผล `exit 100` ข้างต้นเป็นของรอบที่ระบุใน path เท่านั้น. `case_inputs.json` ยังมีคำอธิบาย ENV-01 ที่ว่าไม่มี after-scan ซึ่งไม่ตรงกับไฟล์ `profiles/patch_runs/*-after.json`; ให้ยึด artifact ของ run ที่เลือกและปรับบันทึกเฉพาะเมื่อเทียบไฟล์จริงแล้ว

ทุกเคสและทุกโปรไฟล์ควรมีหนึ่งผลสรุปใน run directory ใหม่ แม้ไม่มี prompt หรือไม่ได้รัน patch. ตัวอย่างรายการที่ต้องกรอก:

```json
{
  "case_id": "ENV-01",
  "profile_id": "viper",
  "run_id": "<UTC run id>",
  "decision": "<status จาก decision_result.json หรือ NOT_RUN>",
  "decision_reason": "<ข้อความจากผลจริง>",
  "missing_evidence": [],
  "evidence_references": [],
  "prompt_readiness": "<ค่าจาก readiness.json หรือ NOT_RUN>",
  "prompt_path": null,
  "prompt_sha256": null,
  "opencode_status": "NOT_INVOKED",
  "opencode_exit_code": null,
  "response_validation": "NOT_RUN",
  "patch_status": "NOT_RUN",
  "patch_exit_code": null,
  "patch_failure_stage": null,
  "patch_failure_reason": null,
  "after_scan_status": "NOT_RUN",
  "after_scan_path": null,
  "remaining_cve": null,
  "artifact_paths": {}
}
```

ค่าตัวอย่างเป็น **โครงช่องว่าง** ไม่ใช่ผล ENV-01 จริง. หากไม่มี prompt ให้ `decision_reason`/`missing_evidence` บอกเหตุผลตาม Decision Engine. หากมี prompt แต่ไม่มี patch ให้ระบุว่า OpenCode ไม่คืน script, response validation ไม่ผ่าน, หรือ script ถูกปฏิเสธเพราะอะไร. หาก patch ล้มเหลว ให้ `patch_failure_stage` แยก `APT_UPDATE`, `PACKAGE_INSTALL`, `SCRIPT_VALIDATION`, `TIMEOUT` หรือ stage ที่ log พิสูจน์ได้จริง; บันทึก exit code และ log path เสมอ. หลังสแกนแล้ว CVE ยังอยู่ให้บันทึกเป็น remediation failure ไม่ใช่ scan failure

เก็บไฟล์ดิบไว้แยก `artifacts/<run-id>/<case-id>/profiles/<profile>/`; บันทึก LLM response ของ run ใหม่ใน `research/ROUND-01/pilot-10/recording/<case-id>/<run-id>/llm_response.json` แล้วอ้าง path/hash จาก `recording/experiment.json` และ `matrix.json`. อัปเดต `recording/matrix.csv` ด้วย. `recording/llm_response.json` เดิมเป็นของ ENV-01; อย่าเขียนทับหรือใช้ response นั้นเป็นผลเคสอื่น. เมื่อจบแต่ละเคส ให้ตรวจว่า record ครบทั้งห้า Research Profiles และ Universal รวมถึงรายการที่ `NOT_RUN`; จากนั้นค่อยไปเคสถัดไป
