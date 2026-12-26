# Research Profile Pilot — 5 Cases

สถานะ: `IN_PROGRESS` — บันทึกเฉพาะข้อมูลที่มีหลักฐานอยู่ใน repo ตอนนี้

## ที่มาของรูปแบบบันทึก

- แผน 5 เคส: `artifacts/research_profile_pilot_design/REPORT.md`
- รูปแบบ run/evaluation/checklist เดิม 30 planned runs: `research/experiments/EXP-01-20261218/run_manifest.json`, `runs/*/evaluation-pending/checklist.json`, `evaluation_record.json`
- EXP-01 ระบุว่าเป็น planning/prompt preparation; inference ทั้ง 12 รายการเป็น `BLOCKED`, `inference_attempted=false`, และไม่มีผลโมเดลจริง (`experimental_design.md`, `run_manifest.json`). จึงใช้เป็นแบบบันทึกเท่านั้น ไม่คัดลอกผลมาเป็นผลของ 5 เคสนี้

## ไฟล์ในชุดนี้

- `cases.json` — case inventory, source bundle path/hash, readiness และสถานะข้อมูล
- `runs.json` — profile decisions/prompts ที่มีจริงของ CASE-01; CASE-02–05 ยัง `NOT_RUN`
- `checklist.json` — checklist ปัจจุบัน กรอกเฉพาะ generation/replay/evidence; LLM/response/patch checks เป็น `NOT_RUN`
- `README.md` — วิธีอ่านและข้อจำกัด

## Snapshot ที่บันทึกแล้ว

- CASE-01: v2 bundle มี Host Authority relations; Self-Patch, FOB และ VIPER เลือกและสร้าง Prompt ได้ ส่วน Ponta/Death ไม่มี Prompt ตามผล Decision
- CASE-02–05: มี artifact/bundle ระบุใน `cases.json`; ห้ามนับเป็น fresh v2 replay หรือผล LLM
- Metrics ของ token, model latency, response quality และ patch success ยัง `UNAVAILABLE` หรือ `NOT_RUN`

## วิธีต่อรายการ

คงไฟล์ต้นฉบับไว้และเพิ่ม run ใหม่ใน `runs.json` พร้อม bundle/prompt/manifest hash, command/exit code, decision, readiness และสถานะ review หากมีหลักฐานเพิ่มให้บันทึก path/hash ใหม่ ห้ามแก้ค่าเดิมให้กลายเป็น verified โดยไม่มี verification ใหม่
