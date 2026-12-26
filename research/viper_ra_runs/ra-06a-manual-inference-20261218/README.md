# RA-06A Manual Inference — NOT_RUN

Baseline: `../sa-offline-candidate-20261217T204100Z/`. ชุดนี้เตรียมการทดลองเท่านั้น ทั้งสาม run ยังไม่มี response และ Human Evaluation ยัง pending

1. ก่อน R01 ผู้วิจัยบันทึก model ID, provider/ช่องทาง และ configuration ที่ตรวจสอบได้ใน `experiment_configuration.json` และ `review-packets/P00-Rxx/manual_run_metadata.json` โดยใช้ชุดเดียวกันทั้งสาม run หากมีการเปลี่ยนให้บันทึก deviation ตามจริง
2. สำหรับแต่ละ `P00-R01`, `P00-R02`, `P00-R03` เปิดบทสนทนาใหม่โดยไม่มี history แล้วส่งเนื้อหาทั้งหมดของ `generation/P00-Rxx/final_prompt.txt` ตามลำดับ โดยไม่แก้ไข Prompt และไม่ execute Script
3. เก็บ Raw Response แต่ละ run ตามที่ได้รับก่อนประมวลผล พร้อม run ID และบันทึก errors แยกจาก response ที่ไม่ผ่าน validation ห้ามแก้คำตอบหรือทดลองซ้ำเพื่อแทนผลเดิม
4. บันทึก input/output tokens, processing time, monetary cost, human effort และ retry count แยกแต่ละ run พร้อมหลักฐาน หากวัดไม่ได้ให้ระบุ `UNAVAILABLE` และเหตุผล ขนาด prompt ที่บันทึกไว้เป็น bytes ของไฟล์ต้นฉบับ
5. ส่ง Raw Response และ metadata กลับให้ Orchestrator เพื่อใช้ E01 parser/validator สร้าง packet ใหม่ใน directory ที่ยังไม่มีอยู่ โดยคง packet `NOT_RUN` เดิมไว้ สำหรับผู้วิจัยสองคนตรวจ checklist อย่างอิสระ

`manual_run_metadata.json` เป็นแบบบันทึกแยกจาก E01 `bindings.json` จึงต้องเก็บหลักฐานและ hash ของ metadata/response ที่ได้รับจริงในการจัดทำ packet หลังการทดลอง ค่า `UNKNOWN` และ `UNAVAILABLE` ในชุดนี้ยังไม่ใช่ข้อมูล model หรือผลทดลองจริง

Prompt SHA-256 ทั้งไฟล์: `371a8cba744b5d494186c0d0276828aa7f14c8cda9d5adf2fe0bff61fc4a4806`. Composer body SHA-256 ใน manifest: `4e741cb0ca9a549bb46a02d1bc35f6b816342921ccb3c49777062bd80d60e671`. Checklist SHA-256: `d0e1cc59200f61131cb1950b8714a3d54fecf106dd45b1ba04fd1191abeb1c50`.
