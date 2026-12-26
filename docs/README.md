# ดัชนีเอกสาร

เริ่มจากเอกสารตามงานด้านล่าง เอกสารผลทดลองที่มี run ID อยู่ใน `artifacts/` หรือ `research/` ให้ใช้ path ของรอบนั้นเป็นหลักฐานตามบริบทเดิม

## ใช้งานและภาพรวม

- [คู่มือ CLI ภาษาไทย](MANUAL_TH.md)
- [ภาพรวม pipeline](architecture/SYSTEM_PIPELINE_FLOW_TH.md)
- [ขั้นตอนและ data lineage](architecture/STEP4_ANALYSIS_DEEP_DIVE_TH.md), [Resolver ถึง Patch](architecture/RESOLVER_TO_PATCH_DEEP_DIVE_TH.md), [ที่มาของค่าใน forms](architecture/FORM_PROVENANCE_DEEP_DIVE_TH.md)
- [Agent handoff](AGENT_README.md)

## Architecture และ design

- [Multi scanner design](design/MULTISCANNER_DESIGN.md)
- [Target aware resolver design](design/TARGET_AWARE_RESOLVER_DESIGN.md)
- [เอกสาร architecture ทั้งหมด](architecture/)

## LLM และ Patch Assist

- [Attack Form LLM scope](llm/ATTACK_FORM_LLM_SCOPE.md) · [Patch Form LLM scope](llm/PATCH_FORM_LLM_SCOPE.md)
- [Field level design](llm/LLM_FIELD_LEVEL_DESIGN.md) · [Reasoning benchmark](llm/LLM_REASONING_BENCHMARK.md)
- [Patch Assist และ Evidence Collector](patch-assist/)

## Lab, audit และงานประกอบ

- [Lab cases](lab/LAB_CASES.md) · [ผล Trivy ของ NtNJP](lab/trivy_NtNJP/)
- [Audit และแผนงาน](audit/)
- [Proposal defense](proposal-defense/)
- [License preflight](dependencies/unified-resource-discovery-license-preflight.md)
- [บันทึก session](history/session-log-2026-09-09.md)

## Research และผลการทดลอง

- [โปรโตคอลวิจัย v1](RESEARCH_PROTOCOL_v1.md) · [v2](RESEARCH_PROTOCOL_v2.md)
- [วิธีรัน research case](../doc/RUNNING-RESEARCH-CASE.md) · [บันทึก ENV-04 replay](../doc/ENV-04-replay-20261223.md)
- [Full pipeline demo และรายงาน](../full-pipeline-demo/README.md)
- [ชุดงานวิจัย](../research/) · [Research profiles](../research_profiles/)
- [Review bundles](../review-bundles/)

## คู่มือหลักฐาน package remediation

- [Positive evidence guide — CVE-2023-4911](../Kalama-OS-Package-Positive-Evidence-Guide-CVE-2023-4911.md)
- [Remediation evidence guide — CVE-2018-0732](../Kalama-OS-Package-Remediation-Evidence-Guide-CVE-2018-0732.md)

## หมายเหตุ path

- Protocol และไฟล์ hash อยู่ที่เดิม เพราะ source manifest อ้าง path เหล่านี้
- เอกสารวิจัยและ artifact บันทึก path ตามรอบทดลองไว้ อย่าย้ายหรือเปลี่ยนชื่อโดยไม่ปรับการอ้างอิงของรอบนั้น
