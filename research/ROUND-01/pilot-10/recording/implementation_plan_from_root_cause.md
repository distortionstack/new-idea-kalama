# VIPER Pilot-10 — Root Cause Remediation & Controlled Rerun

แผนนี้แทนฉบับสรุปก่อนหน้า โดยยึดข้อกำหนดในไฟล์ `Pasted text.txt` ที่ผู้ใช้แนบเมื่อ 2026-12-23 และเติมจุดเชื่อมกับโค้ดปัจจุบัน แผนกำลังดำเนินการ; สถานะด้านล่างแยกงานที่เริ่มแล้วออกจากงานที่ยังไม่ผ่านการตรวจ

## ขอบเขตที่ล็อก

- เป้าหมายเคสใหม่คือ `image + CVE + package` หนึ่งคู่ต่อเคส โดย target ต้องมีอยู่จริงใน Trivy report และ occurrence ต้องไม่กำกวม
- เก็บ raw report เต็มและ package อื่นเป็น context/source evidence; ห้ามเลือก target เพื่อเพิ่ม READY rate หรือเปลี่ยนกฎของ Profile
- ประเมินทั้ง VIPER, Self-Patch, FOB, Ponta, Death Is Not the End และ Universal Zero-Shot ด้วย Bundle เดียวกันต่อเคส
- ขอบเขตการรันหยุดที่การสร้าง/บันทึก prompt และผล Profile: ไม่เรียก OpenCode, ไม่รัน patch, ไม่รัน exploit
- ใช้ raw Trivy report เดิมก่อน; สแกนใหม่เฉพาะเมื่อรายงานเดิมใช้ไม่ได้หรือไม่พอ และบันทึก input revision ใหม่
- ทุกผลใหม่อยู่ใต้ revision/run directory ใหม่ ห้ามเขียนทับ baseline, `experiment.json`, `matrix.json`, `matrix.csv`, `latest_run` หรือ artifact เดิม
- `PARTIAL` ไม่ได้ block prompt โดยตัวมันเอง: ตรวจ Bundle schema ก่อน แล้วใช้ Decision/readiness ของ Profile นั้นตามกฎเดิม

## แผนที่โค้ดและผลต่อผู้ใช้

| เรื่อง | จุดในโค้ดปัจจุบัน | ผลที่ต้องรักษา |
|---|---|---|
| CLI selection | `standalone_patch_assist/cli.py::_collection_options`, `_collection_request`; `pipeline.py::build_collection_request` | `--finding` เดิมยังใช้ได้; target ใหม่ต้องผูกกับ CVE เดียวอย่างชัดเจน |
| Report scoping | `standalone_evidence_collector/service/collector.py::_selection_ids`, `_select_report`, `EvidenceCollectorService.collect` | raw report bytes/source evidence คงเดิม; selector ที่ไม่พบ/กำกวมต้อง error ไม่เลือก occurrence แรก |
| Trivy provider | `standalone_evidence_collector/providers/adapters/trivy_import/adapter.py::_selection` | selector mapping ต้องถูกอ่านเป็น CVE list อย่างถูกต้อง |
| Acquisition helpers | `standalone_evidence_collector/service/acquisition_runtime.py::_selected_fixed_versions` และ advisory collection | mapping selector ต้องไม่ทำให้ package version/advisory lookup เสีย; FixedVersion ยังไม่ใช่หลักฐาน availability |
| Bundle target binding | collector request `scope` มี `vulnerability_selectors` และ `component_instance_selectors`; Profile decision consumers ยังต้องตรวจ | ห้ามถือว่าการกรอง collector เพียงอย่างเดียวทำให้ target semantics ถึง Profile แล้ว; ต้องพิสูจน์เส้นทางก่อน replay |
| Authority | `standalone_patch_assist/assembler/relation_producer.py::produce_debian_candidate_correction`, `produce_debian_candidate_compatibility`; `pipeline.py::produce_relations_after_collection` | เก็บ input/output validation issues; schema failure แยกจาก Authority rejection และห้ามยกระดับ UNKNOWN |
| Import/resource | `providers/adapters/trivy_import/adapter.py::create_provider_spec`, `_preflight_collection_counts`, `_collection_counts`; `service/acquisition_planner.py` | timeout ใช้ effective minimum ระหว่าง provider/resource cap; ตรวจ stage/count ก่อนปรับ limit |
| Formatter | `standalone_patch_assist/composer.py::compose`, `formatting/formatter.py::format_patch_prompt_input` และ `_fit` | cap ปัจจุบันสูงสุด 24,000 chars; ห้ามตัด essential facts/references หรือกลบ formatter error เป็น evidence error |
| Tests | `standalone_evidence_collector/tests/service/test_collector.py`, `standalone_evidence_collector/tests/integration/test_fresh_candidate_pipeline.py`, `standalone_patch_assist/tests/test_debian_authority.py`, `standalone_patch_assist/tests/formatting/test_formatter.py` | ทดสอบ contract, truth preservation, backward compatibility และ prompt integrity ตามการเปลี่ยนจริง |

## ลำดับดำเนินงานและสถานะ

### 1. Target contract — implementation บางส่วน; ยังไม่ผ่าน acceptance

1. ล็อก case target จาก report ที่มีหลักฐาน ไม่สร้าง CVE/package จากคำอธิบายหรือ FixedVersion อย่างเดียว
2. รองรับ selector ที่ระบุ CVE + component และ optional installed version/PURL สำหรับแยก occurrence
3. ปฏิเสธ pair ที่ไม่พบหรือยังมีหลาย occurrence; ไม่เลือกตัวแรก
4. เดิน request → provider → Bundle scope → Resolver/Profile consumer ให้ครบก่อนใช้ผลเพื่อเปรียบเทียบ
5. รักษา CVE-only callers และ CLI behavior เดิม

**ทดสอบ:** CVE เดียว/หลาย package, pair ที่มีจริง, pair ที่ไม่มี, duplicate package occurrences, optional identity disambiguation, raw report retention, legacy CVE-only selection.

**ทำแล้วใน working tree:** `collector.py` รับ mapping `{cve, component_name, installed_version?, purl?}`; ไม่พบ/พบหลาย occurrence จะ error; CLI รับ `--target-package`, `--target-installed-version`, `--target-purl` และยังคง `--finding` เดิม; Trivy adapter/acquisition helper อ่าน CVE จาก mapping; เพิ่ม regression tests สำหรับ selector และ CLI request.

**ตรวจแล้ว:** `./.venv/bin/python -m unittest standalone_evidence_collector.tests.service.test_collector standalone_patch_assist.tests.test_cli` ผ่าน 11 tests; เพิ่มเติม `...trivy_import.test_adapter ...test_fresh_candidate_pipeline ...test_generic_acquisition_pipeline` ผ่าน 20 tests (3 skipped).

**ยังไม่ผ่าน acceptance:** ต้องยืนยัน component identity → Bundle scope/target reference → Profile decision consumer, รักษา related components เป็น context ใน Bundle, ตรวจ raw source retention และเลือก target จริงครบ 10 เคสจาก report ก่อน rerun. จนกว่าจะทำครบ ห้ามใช้ selector change นี้สร้างผล matrix ที่อ้างว่าเป็น target-aware Profile replay.

**เพิ่มเติมจากการแก้ ENV-03/08:** Trivy adapter ใช้ CVE+component selector ตอนสร้าง observations โดยคง JSON pointers ไปยัง raw report เดิม; regression ยืนยันทั้ง target-only observations และ block เมื่อ selected finding มี executable marker. Targets ทั้ง 10 ถูกบันทึกไว้ที่ `case_inputs.json::pilot10_target` พร้อม report hash.

### 2. Authority diagnostics และ schema integrity — ยังไม่เริ่ม

สำหรับ ENV-04/11/13 ให้บันทึก Bundle validation ก่อน producer, producer input, generated delta, validation หลัง producer, issue code/path/reference, authority/source/candidate identity และ execution outcome แยกจาก evidence conclusion. Root cause ของ `candidate correction production produced invalid bundle` ยังห้ามสรุปจนเห็น issue จริง

แก้เฉพาะ field mapping/reference defect ที่ทำซ้ำได้จาก fixture; เก็บ negative/unknown/provider-failure ตามจริง. ใช้ ENV-18/23 แยกกัน ห้ามยืม authority result ข้าม image/release.

### 3. Import/resource — ยังไม่เริ่ม

- ENV-03/08: instrument parse/import/identity/provider stage, elapsed และ effective timeout. `timeout_seconds=1` จาก provider spec มีผลเพราะ planner cap ด้วยค่าน้อยกว่า; ปรับเฉพาะเมื่อพิสูจน์ stage ที่หมดเวลา
- ENV-07: report เดิม 11,291,210 bytes เกิน 10,485,760 bytes 805,450 bytes. ประเมิน budget จาก input/overhead จริง; ห้าม truncate
- ENV-27: วัดความหมายและจำนวนที่ทำให้ `candidates limit exceeded`; กำหนด target scope ก่อนปรับ limit และห้ามนับ candidate scope เอาเอง

**แก้และทดลองแล้วเฉพาะ ENV-03/08:** provider specs ที่มี timeout 1 วินาทีและพบ timeout ใน artifacts ถูกขยายเป็น 10 วินาที; ใช้ Trivy report เดิม, target pair ที่บันทึกใน case manifest, และ snapshot cap 80 MiB ต่อ run (เดิม 10 MiB). ทั้งสอง Bundle validate ได้และ Viper สร้าง `PACKAGE_CHANGE` prompt. ยังขาด apt/repository transaction evidence. Regression ชุดที่แตะผ่าน 70 tests.

`max_snapshot_bytes` คือเพดานขนาด snapshot ของ Collector จาก `limits.json`, ไม่ใช่ข้อจำกัดของ Trivy หรือ Viper. ENV-07 เกิน cap เดิม 10 MiB; ENV-03/08 มี report file ราว 91 MiB และ provider document ราว 73 MiB.

### 4. Repository/candidate provenance — ยังไม่เริ่ม

สำหรับ ENV-01/04/11/13/18/23/27 แยก package identity, installed version, distribution/release/architecture, configured repositories, historical origin, candidate availability, correction และ compatibility. Repository config ปัจจุบันไม่พิสูจน์ historical origin โดยอัตโนมัติ; ใช้ allowlist และ provenance ของ image/release; ข้อมูลที่พิสูจน์ไม่ได้คง `UNKNOWN` พร้อมเหตุผล.

### 5. Profile/formatter integrity — ยังไม่เริ่ม

ตรวจ evidence coverage, omitted facts และ budget ก่อนแก้ formatter. แก้เฉพาะ duplication/serialization ที่พิสูจน์แล้วว่าไม่ทิ้ง semantic content. แยก Decision, strategy, readiness, prompt generation status/error และ prompt artifact. รักษา `INSUFFICIENT_EVIDENCE`, `UNSUPPORTED`, `ERROR`, `INFORMATION_REQUIRED` แยกกัน.

### 6. Revisioned run, controlled collection/replay — ยังไม่เริ่ม

1. เก็บ baseline เดิมไว้ครบ; สร้าง revision/run ID ใหม่และบันทึกเหตุผลการแก้ case scope
2. ล็อก CVE/package จาก raw report ก่อน replay; ไม่ทดลอง target หลายตัวแล้วเก็บตัวที่ READY
3. ใช้ raw report เดิมก่อน; scan ใหม่เฉพาะเมื่อจำเป็น พร้อม report hash/input revision/source revision/time
4. ต่อเคสเก็บ manifest, code/config snapshot, provider/stage/resource diagnostics, Authority diagnostics, Bundle/validation, หก Profile results, readiness, prompt path/hash และ failure reason ตามที่เกิดจริง
5. Collection status PARTIAL ไม่ห้าม Profile อัตโนมัติ หาก Bundle valid; ห้ามสร้าง empty-success artifact
6. เก็บผลใน run directory ใหม่และสร้างรายงานเปรียบเทียบ baseline โดยแยก infrastructure, evidence, scope, decision และ prompt-generation changes

**ไม่รวม:** OpenCode, patch execution, exploit retesting หรือการเขียนทับ baseline.

## ลำดับเคส

| เคส | งานที่ต้องยืนยัน |
|---|---|
| ENV-01 | positive control; repository context จากหลักฐานจริง |
| ENV-03 | import timeout stage และ replay เมื่อมี Bundle valid |
| ENV-04 | target pair; correction/compatibility output validation |
| ENV-07 | snapshot budget/import evidence |
| ENV-08 | timeout diagnostics แยกจาก ENV-03 |
| ENV-11 | target, repo/authority, essential prompt overflow |
| ENV-13 | target และ producer schema trace |
| ENV-18 | target/repository/authority สำหรับ image นี้ |
| ENV-23 | target/repository/authority แยกจาก ENV-18 |
| ENV-27 | target ก่อน limits, candidate counts, formatter overflow |

## Acceptance / รายงาน

- Regression ผ่านก่อน full batch; รายงาน failing tests ที่เป็น defect เดิมแยกจาก regression ใหม่
- ครบ 10 เคส × 6 Profiles เมื่อ input ผ่าน preflight; blocker ต้องบันทึก ไม่สร้าง success ปลอม
- รายงาน collection/import/validation/target/authority metrics แยกจาก Profile decision/readiness/prompt metrics และให้ denominator ชัด
- สรุปจำนวน prompt generated / all cases, / invoked cases และ / ready cases เท่าที่มีข้อมูล; ไม่จัดอันดับ Profile จาก READY rate อย่างเดียว
- ส่ง implementation report, changed files, regression results, collection report, 60-entry profile matrix, prompt artifacts, baseline comparison และข้อจำกัด
- ผล `UNSUPPORTED`, `INSUFFICIENT_EVIDENCE`, `INFORMATION_REQUIRED` ยอมรับได้เมื่อเป็นผลตามกฎเดิมและมีเหตุผล/หลักฐาน
