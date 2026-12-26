# Exploratory Pilot — Manual Inference

การทดลองนี้มีหนึ่ง response ต่อหนึ่ง model ตามที่ผู้วิจัยรายงาน แยกจาก RA-06A ที่กำหนดหนึ่ง model สาม runs ผลยังไม่ใช่การเปรียบเทียบประสิทธิภาพ

ใช้ baseline `../sa-offline-candidate-20261217T204100Z/` ตรวจ bindings และ checklist แล้ว replay ผ่าน E01 สำหรับทั้งสามชุด Prompt ที่อ้างอิงมี SHA-256 ทั้งไฟล์ `371a8cba744b5d494186c0d0276828aa7f14c8cda9d5adf2fe0bff61fc4a4806` การใช้ prompt นี้จริงในการทดลองเป็นข้อมูลที่ผู้วิจัยรายงาน ยังไม่มีหลักฐานการส่ง prompt หรือ model configuration ให้ตรวจสอบ

Raw responses ใน `raw/` ถอดจากข้อความที่ผู้วิจัยวางในบทสนทนา โดยแยกชื่อ model ออกและบันทึก newline ท้ายไฟล์ จึงยังยืนยัน bytes เทียบกับ export ต้นฉบับหรือ markdown formatting ในช่องทาง LLM ไม่ได้ ห้ามแก้ไฟล์เหล่านี้เพื่อให้ parser ผ่าน

| Model | Packet | Parser | Validator |
|---|---|---|---|
| Gemini Hydrogen | `packets/gemini-hydrogen/` | ERROR | NOT_RUN |
| Qwen 3.7 Plus | `packets/qwen-3.7-plus/` | ERROR | NOT_RUN |
| GPT-5.6 | `packets/gpt-5.6/` | ERROR | NOT_RUN |

ทั้งสามชุดมี error `expected a JSON metadata block and optional separate script block` เพราะข้อความที่ได้รับไม่มี fenced JSON block ตาม parser ผล validation จึงยังไม่ทราบ ไม่อาจสรุปความถูกต้องของเนื้อหาหรือ script จากผลนี้

Prompt size 24,863 bytes ต่อชุดจากไฟล์ baseline; input tokens, output tokens, processing time, monetary cost, human effort และ retry count เป็น UNAVAILABLE เพราะไม่มีหลักฐานค่าแยกตาม run Model ID เป็นชื่อที่ผู้วิจัยระบุ ช่องทางและ configuration ยัง UNKNOWN

## การตรวจโดยผู้วิจัย

ผู้วิจัยสองคนตรวจ `checklist.json`, `raw_response.txt`, `final_prompt.txt`, `evidence_bundle.json` และ `response_assessment.json` ใน packet ของแต่ละ model แยกกัน และบันทึกชื่อผู้ตรวจ ผล เหตุผล หลักฐาน วันที่ และข้อจำกัดในไฟล์ review แยกของแต่ละคน โดยคง packet และ bindings ต้นฉบับไว้ ห้าม execute script

E01 record ปัจจุบันระบุ `ERROR` หรือ `NOT_RUN` สำหรับรายการที่ parser ไม่ผ่าน E01 contract ไม่รับ PASS/FAIL สำหรับ observation เหล่านี้ จึงยังไม่ควรใส่ผล PASS/FAIL ลง `record.json` หรือนับเป็นผลสำเร็จ สามารถบันทึกข้อสังเกตของมนุษย์แยกไว้รอข้อมูลต้นฉบับและวิธีประเมินที่ SA ยอมรับ หากผู้วิจัยมี raw export พร้อมรูปแบบเดิมและหลักฐาน prompt/model settings ให้ส่งกลับมาเพื่อสร้าง packet ใหม่โดยเก็บชุดนี้ไว้
