# Evaluation Support Tool — Audit และคู่มือสำหรับ SA

ขอบเขต: `research/viper_e01/patch_generation.py`, `contract.py`, checklist และ packets ที่มีอยู่ ตรวจ source และรัน offline tests โดยไม่เปลี่ยน implementation หรือเกณฑ์ ข้อมูลตัวอย่าง synthetic อยู่แยกจากการทดลองจริง

## Checklist และเงื่อนไขการตัดสิน

Checklist จริง: `research/viper_e01/patch_generation_checklist.json` version `patch-generation-draft-1` มี acceptance criteria แบบบรรยาย แต่ **ไม่มีนิยาม PASS, FAIL และ NOT_APPLICABLE หรือ threshold อย่างเป็นทางการแยกรายข้อ** ตารางนี้อธิบายสิ่งที่ระบุจริง ไม่ใช่เกณฑ์ใหม่ที่ SA อนุมัติ

| Check | คุณสมบัติและหลักฐานที่ checklist ระบุ | ผู้ตรวจและข้อจำกัด |
|---|---|---|
| `response_contract` | schema v4 และ deterministic validation; เก็บผลและข้อผิดพลาด | ระบบ parse และเรียก validator หาก parse ผ่าน; ผู้วิจัยตรวจผลได้ หาก parse ล้มเหลวเป็น ERROR ไม่ใช่ validator FAIL |
| `evidence_traceability` | reference ที่อ้างต้องตรวจเทียบ evidence และรองรับ rationale; บันทึก claims ที่ไม่มีหลักฐาน | ผู้วิจัยตรวจความหมาย ระบบไม่ได้ยืนยันว่าหลักฐานรองรับ claim |
| `requirements_and_limitations` | สำหรับ conditional generation ให้ตรวจ requirements ที่ดำเนินการได้และความไม่แน่นอน/ข้อจำกัด | ผู้วิจัยตรวจ; criteria ไม่กำหนดเกณฑ์สำหรับทุกสถานะ |
| `script_review` | ตรวจ target, operations, failure behavior และ strategy | ผู้วิจัยตรวจโดยไม่ execute; checklist ยังไม่กำหนดเงื่อนไข NA เมื่อไม่มี script |
| `verification_boundary` | แยก static validation, execution observations และ evidence ว่าแก้ช่องโหว่; ข้อมูล runtime ที่ขาดเป็น unverified | ผู้วิจัยตรวจ; ไม่มี runtime evidence จึงสรุป remediation success ไม่ได้ |

เหตุผล/หลักฐานอาจถูกพิจารณาทั้งใน traceability และ requirements; script review กับ verification boundary มีจุดร่วมเรื่อง script แต่ตรวจคนละประเด็น นี่เป็นข้อสังเกต ไม่ใช่ข้อสรุปให้ลบเกณฑ์ (`research/viper_e01/patch_generation_checklist.json:2`). `contract.py:11,103–112` รองรับ decision PASS, FAIL, NOT_APPLICABLE และสถานะอื่น พร้อม reason แต่ไม่ได้กำหนดความหมายรายข้อหรือพิสูจน์ความถูกต้อง

ระบบสร้าง observation จาก parser/validator และสำหรับข้ออื่นเพียงระบุว่ามี parsed proposal ให้ตรวจ (`patch_generation.py:107–157`) ค่า OBSERVED ไม่ใช่ผล human review เมื่อ parse ไม่ผ่าน contract observation เป็น ERROR และอีกสี่ข้อเป็น NOT_RUN; record ไม่รับ PASS/FAIL ของ observation ที่ไม่ใช่ OBSERVED (`contract.py:88–127`) ผู้วิจัยอ่านเนื้อหาจาก raw และบันทึกข้อสังเกตแยกได้ แต่ packet ปัจจุบันไม่รองรับคะแนนเนื้อหา PASS/FAIL แยกจาก parse failure ในกรณีนี้

## วิธีใช้งานสำหรับผู้วิจัยสองคน

1. เปิด packet ของ run ที่ต้องการ อ่าน `final_prompt.txt`, `raw_response.txt`, `evidence_bundle.json`, `checklist.json`, `response_assessment.json`, `metadata.json` และ `script_proposal.txt` เท่าที่มี ดู `bindings.json` เป็นหลักฐานของ packet เดิม ห้ามรัน script
2. ให้แต่ละคนตรวจอย่างอิสระและเก็บหลักฐานของตน แล้วทำ **สำเนา** `record.json` ไปยังไฟล์ reviewed ใหม่ การเขียนทับ packet เดิมทำให้ hash ของ record ใน `bindings.json` ไม่ตรง
3. สำหรับแต่ละรายการใน `quality` เพิ่ม entries ใน `reviews` สูงสุดสองคน โดย `reviewer_id` ต้องต่างกัน `decision` ต้องเป็นสถานะที่ contract รับ `reason` ไม่ว่าง และ `timestamp` เป็น ISO 8601 พร้อม timezone ตัวอย่างด้านล่างเป็นรูปแบบเท่านั้น ไม่ใช่ผลประเมินจริง:

```json
{"reviewer_id":"reviewer-1","decision":"PENDING_REVIEW","reason":"ระบุเหตุผลและหลักฐานที่ตรวจ","timestamp":"2026-12-18T00:00:00Z"}
```

4. `quality[].evidence_refs`, `rationale`, `missing_evidence`, `limitations`, `verification_method` เป็นข้อมูลระดับ check; ระบุ reference เฉพาะของผู้ตรวจใน `reason` ได้ แต่ไม่มี field evidence_refs แยกแต่ละ reviewer ระบบตรวจรูปแบบ ไม่ตรวจว่าหลักฐานมีจริงหรือการประเมินเป็นอิสระ (`contract.py:100–119`; `README.md:3`)
5. สถานะ `NOT_RUN` ของ `review_status` ไม่อนุญาต reviews; การบันทึก pending ในรายการดังกล่าวต้องใช้ `PENDING_REVIEW` โดยคง observation ที่แท้จริงไว้ ห้ามปลอม observation เพื่อให้บันทึก PASS/FAIL ผ่าน (`contract.py:111–127`). การกำหนด PASS/FAIL/NA เชิงเนื้อหายังต้องให้ SA กำหนดเกณฑ์ชัดเจน ผู้ตรวจสองคนสามารถตัดสินต่างกันและเก็บเหตุผลแยกกันได้
6. ตรวจโครงสร้างและคำนวณสถิติต่อ record ด้วยคำสั่งด้านล่าง โดยใช้ checklist ที่แนบกับ packet:

```bash
./.venv/bin/python -B -m research.viper_e01.patch_generation \
  --reviewed-record path/to/reviewed-record.json \
  --checklist path/to/checklist.json
```

CLI พิมพ์ผลไป stdout ไม่มี UI หรือคำสั่งเพิ่ม review โดยตรง และผล reviewed record ที่แก้เองไม่ได้ถูกเพิ่มใน bindings เดิม ต้องเก็บไฟล์ใหม่และ hash แยกตามกระบวนการวิจัย

## สถิติที่คำนวณจริง

`review_statistics` ตรวจ record ก่อนคำนวณ ใช้ 1 record ต่อครั้ง (`patch_generation.py:49–75`); หน่วยนับเป็นคนหรือ check ไม่มีเปอร์เซ็นต์ คะแนนรวม หรือสถิติข้าม run

| ชื่อ | วิธีคำนวณ / ข้อมูล | หน่วย |
|---|---|---|
| `human_reviews_expected` | ค่าคงที่ 2 | คน |
| `human_reviews_recorded` | จำนวน reviewer_id ไม่ซ้ำที่มี entry รวมผู้ที่ยัง pending | คน |
| `reviewers`, `human_decisions` | รายชื่อและ map check → reviewer → decision | รายการ / map |
| `reviewed_checks` | จำนวน check ที่มี decision PASS, FAIL หรือ NOT_APPLICABLE อย่างน้อยหนึ่งคน | check |
| `paired_checks` | จำนวน check ที่มีสอง reviews และทั้งคู่เป็น PASS, FAIL หรือ NOT_APPLICABLE | check |
| `matching_checks` | paired checks ที่ decision สองคนตรงกัน รวม NA/NA | check |
| `differing_checks` | paired_checks ลบ matching_checks | check |
| `pending_checks` | จำนวน checks ทั้งหมดลบ paired_checks; รวม check ที่มีเพียงหนึ่งคนหรือตัดสินไม่เสร็จ | check |
| `unreviewed_checks` | จำนวน checks ที่ reviews ว่าง; ถ้ามี entry pending แล้วจะไม่ถูกนับ | check |

`stats.json` จาก `build_packet` เพิ่ม `response_received` เป็น bool, `parse_success` เป็น null เมื่อไม่มี response, `validator_valid` เป็น null เมื่อไม่มีผล validator, `remediation_success` เป็น null และแสดง cost/provenance (`patch_generation.py:192–199`). ค่าเหล่านี้ไม่ถูกคำนวณใหม่โดย CLI `--reviewed-record` ซึ่งเรียกเฉพาะ `review_statistics`

ตัวอย่างจริง `research/viper_ra_runs/revised-manual-inference-20261218/received-evaluation/gemini-hydrogen/stats.json`: response/parse/validator เป็น true; reviewers 0, reviewed/paired/matching/differing 0, pending/unreviewed 5 และ remediation_success null ผล validator ผ่านไม่ใช่หลักฐาน remediation สำเร็จ

ตัวอย่างทดสอบ `synthetic_record.json` มี review สมมติ: หนึ่ง check PASS/PASS, หนึ่ง PASS/FAIL, หนึ่ง PENDING_REVIEW และอีกสองไม่มี reviews; `synthetic_statistics.json` ได้ reviewed=2, paired=2, matching=1, differing=1, pending=3, unreviewed=2 ตัวอย่างนี้ origin SYNTHETIC และไม่ใช่ผลผู้วิจัยจริง

## Cost

Prompt size เป็น bytes ของไฟล์ `final_prompt.txt` ทั้งไฟล์โดยระบบ; `token_consumption` (tokens), `processing_time` (seconds), `monetary_cost` (สกุลเงินที่ `cost_units.json` รับ), `human_effort` (person-seconds), `retry_count` (count) เป็น UNAVAILABLE/null เมื่อไม่มีค่าที่ส่งเข้า (`patch_generation.py:159–173`). ตัวอย่าง `observed_cost_record.json` มาจาก Gemini packet: prompt 25,294 bytes และรายการอื่น UNAVAILABLE

`build_packet(..., costs=[...])` รับ measurements จากภายนอก แต่ CLI ไม่มี arguments สำหรับ cost และไม่วัด token/time/เงิน/effort/retry อัตโนมัติ แต่ละรายการต้องมี `id`, `kind`, `state`, `value`, `unit`, `provenance`, `evidence_refs`; AVAILABLE ต้องเป็นตัวเลขไม่ติดลบและ count ต้องเป็นจำนวนเต็ม ส่วน UNAVAILABLE ต้องเป็น null (`contract.py:130–154`). แยก input/output tokens โดยใช้ IDs และ provenance ต่างกัน โดยส่งทั้งสองรายการเอง: หากส่ง token kind มาเพียงหนึ่ง ระบบจะไม่สร้าง fallback ของอีกด้าน และไม่มี field input/output โดยเฉพาะ ระบบไม่ตรวจว่า evidence_refs มีอยู่จริง

ไม่มีการสรุป sum/mean หรือเทียบ cost ข้าม run/profile, ไม่มี currency conversion และไม่มี aggregation ตามชนิด token การวิเคราะห์ข้าม run ต้องทำแยกและระบุหน่วย/provenance โดยไม่แทน missing ด้วยศูนย์ (`research/viper_e01/README.md:13`)

## ตรวจแล้วและยังไม่รองรับ

- **Implemented:** v4 parse/validation, E01 record และ checklist binding, สอง reviewer IDs พร้อมเหตุผล, per-record review statistics, storage cost ที่ป้อนจากภายนอก
- **Tested:** offline `research/viper_e01`: 16 passed, 70 subtests passed; synthetic record/statistics ข้างต้นผ่าน `validate_record` และตรวจค่าที่คาดไว้; ตัวอย่าง packet จริงเก็บอยู่เดิม
- **ยังไม่รองรับ:** rubric PASS/FAIL/NA รายข้อที่ครบ, การรับรอง reviewer independence/evidence truth, PASS/FAIL ด้านเนื้อหาของ packet เมื่อ parse ล้มเหลว, automated cost collection และ cross-run/profile statistics; การ replay prompt เก่าต้องใช้ composer รุ่นที่สร้าง prompt นั้น เนื่องจาก E01 เทียบ replay bytes (`patch_generation.py:22–45`)

ไม่มีการแก้ implementation หรือสร้าง human review แทนผู้วิจัย ไม่มีการเรียก LLM หรือ execute patch script
