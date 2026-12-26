# RD-01–RD-03: รายงานรอบแรกสำหรับ SA

สถานะ: RD-01 และ RD-02 ตรวจแบบอ่านอย่างเดียว; RD-03 เป็นข้อเสนอ interface เท่านั้น. ยังไม่มี decision rule ที่ได้รับอนุมัติ และยังไม่เริ่ม RD-04–RD-08. ไฟล์ `definitions.json` ในโฟลเดอร์นี้เป็น **ข้อเสนอ** ไม่ถูกโหลดโดย production.

## 1. นิยามจากงานวิจัยและ traceability

| Profile / มิติที่งานวิจัยศึกษา | นิยามหรือเกณฑ์ที่ตรวจได้ | แหล่งและ origin | สิ่งที่ยังไม่ใช่กฎเลือก patch |
|---|---|---|---|
| VIPER Default / execution mechanism | กลไก `PACKAGE_CHANGE`, `DEPENDENCY_CHANGE`, `ARTIFACT_REPLACEMENT`, `BASE_IMAGE_CHANGE` และสาม prompt components อยู่ใน [default.json](../../standalone_patch_assist/prompt_configs/patch_generation/default.json) (`VIPER_EXTENSION`; canonical local source, SHA-256 `08b42ca88c998c568814b1a909621b2623cfc8948070fb665264de259faef9ea`) | local source, `modules.py:15,44-99`; paper page `UNRESOLVED` | ไม่พบ deterministic selector; `viper_definitions_reference.json` ยังระบุ `DRAFT_PENDING_HUMAN_APPROVAL` ที่ `prompt_configs/README.md:1-12` |
| Self-Patch / ขอบเขตการติดตั้ง | targeted patch ติดตั้งเฉพาะ library ที่ต้องใช้แก้ CVE; download → install → cleanup ใน container กักกัน (`PAPER_DEFINED`) | [ACSOS 2020](https://dance.csc.ncsu.edu/papers/ACSOS20.pdf), p. 22 §II-A Fig. 1, p. 23 §II-D Fig. 2 | whole upgrade เป็นตัวเทียบใน §III-A.4 p. 24; ไม่มี algorithm เลือก APT, pip, source build (`UNRESOLVED`) |
| Fixing Outside the Box / OSS remediation tactic | `AdjVer`, `Patch`, `AltLib`, `ChgConfig`, `Bypass`, `Re-init`; `NoSolu` เป็นหมวดพิเศษที่ทำงานแก้ไม่ได้ (`PAPER_DEFINED`) | [arXiv:2503.23357v1](https://arxiv.org/pdf/2503.23357), PDF pp. 7–9 §4.1.2 Fig. 2 | taxonomy ได้จาก human card sorting และ majority vote (§4.1.1 pp. 6–7), ไม่มีกฎเลือก tactic จาก EvidenceBundle (`PAPER_DERIVED`) |
| Ponta et al. / code status, reachability, update suitability | เกณฑ์ห้าแบบระบุ vulnerable/fixed code ใน release (§2.2), วิเคราะห์ reachability (§§2.3–2.5), CS/DE/RBS/OBS ช่วยเทียบเวอร์ชันปลอดช่องโหว่ (§3) (`PAPER_DEFINED`) | [Ponta, Plate & Sabetta, ESE 25 (2020)](https://link.springer.com/content/pdf/10.1007/s10664-020-09830-x.pdf), pp. 3180–3192 | เกณฑ์ตรวจโค้ดไม่ใช่ selector ของ execution mechanism; ไม่มีสูตร ranking/tie break ที่สั่ง patch เอง (`UNRESOLVED`) |
| Death Is Not the End / image-lineage lifecycle | `IMPLICIT_UPDATE` rebuild บน base ที่แก้แล้ว; `EXPLICIT_UPDATE` เปลี่ยน Dockerfile `FROM`; `OVERWRITE` แก้ใน derived image ขณะ base ยังเปราะบาง; application/base EOL เป็นอีกสองเหตุการณ์ (`PAPER_DEFINED`) | [poster ทางการ IEEE S&P 2026](https://www.ieee-security.org/TC/SP2026/downloads/posters/sp2026posters-final102.pdf), p. 1 §2; [paper DOI](https://ieeexplore.ieee.org/abstract/document/11573571) | เข้าถึงได้เฉพาะ poster; full-paper pages และ decision algorithm เป็น `UNRESOLVED` |

ไฟล์ข้อเสนอ: [VIPER](viper/definitions.json), [Self-Patch](self_patch/definitions.json), [Fixing Outside the Box](fixing_outside_the_box/definitions.json), [Ponta](ponta/definitions.json), [Death Is Not the End](death_is_not_the_end/definitions.json). ทุก criterion ในไฟล์มีตำแหน่งต้นฉบับหรือถูกระบุว่าไม่มี; `decision_criteria: []` หมายถึงยังไม่มีกฎเลือก remediation ที่ใช้ได้.

### Taxonomy / flow จากต้นฉบับ

```mermaid
flowchart TD
  V[VIPER FIX_STRATEGY] --> P[PACKAGE_CHANGE]
  V --> D[DEPENDENCY_CHANGE]
  V --> A[ARTIFACT_REPLACEMENT]
  V --> B[BASE_IMAGE_CHANGE]
```

แผนภาพ VIPER แสดงสี่ execution mechanisms ที่ composer ใช้จริง; subcategories 20 รายการเก็บใน `patch_generation/default.json` และยังไม่ใช่ decision algorithm.

```mermaid
flowchart LR
  S[Self-Patch §II-A] --> D[Detect attack] --> C[Classify CVE] --> T[Targeted patch §II-D]
  T --> I[Download → install → cleanup] --> Q[Quarantined image] --> V[Replay attack]
  W[Whole upgrade] -. comparator §III-A.4 .-> T
```

```mermaid
flowchart TD
  F[Fixing Outside the Box Fig. 2: OSS issue tactic] --> A[AdjVer: upgrade / downgrade]
  F --> P[Patch: source / binary]
  F --> L[AltLib: replace named library]
  F --> C[ChgConfig: external settings]
  F --> B[Bypass: avoid vulnerable part]
  F --> R[Re-init: components / data / building]
  F --> N[NoSolu: special non-actionable]
```

แผนภาพที่สองยืนยันเพียง major และ subcategories ที่อ่านได้จากข้อความ §4.1.2. **ยังถอด operation/subcategory ทั้ง 44 ใน Fig. 2 ไม่ครบ**; [รูปต้นฉบับ PDF p. 8](https://arxiv.org/pdf/2503.23357#page=8) เป็น authority. ห้ามใช้ไฟล์นี้อ้างว่าจำลอง taxonomy ครบแล้ว.

```mermaid
flowchart LR
  P[Fix commits + library releases] --> A[AST code status §2.2] --> R[Reachability §§2.3–2.5] --> M[CS / DE / RBS / OBS §3] --> H[Developer choice]
```

```mermaid
flowchart TD
  I[Inherited CVE in image lineage] --> A[Implicit rebuild]
  I --> B[Explicit FROM change]
  I --> C[Overwrite in derived image]
  I --> D[Application EOL]
  I --> E[Base-image EOL]
```

### ขั้นตอน ตัวอย่าง การตรวจ และข้อจำกัด

| Paper | ขั้นตอนและตัวอย่างของผู้เขียน | วิธีตรวจที่ผู้เขียนใช้ / ข้อจำกัดต่อ VIPER |
|---|---|---|
| Self-Patch | Ghostscript source build ผ่าน `configure`/`make install`; APT และ pip เป็นขั้นตอนอื่นที่กล่าวถึง (p. 23 §II-D Fig. 2) | เริ่ม container ใหม่และ replay attack; วัด memory/disk (pp. 24–26 §III, Table IV). ไม่ได้ให้หลักฐานเลือก installation path อัตโนมัติ |
| Fixing Outside the Box | Putty 0.81 เป็น `AdjVer → upgrade → vulnerable library` (PDF p. 7 §4.1.1) | ประเมินการยอมรับ/ต้นทุนจาก GitHub issues; sampling/manual-label bias (§5.1 p. 19). ไม่ใช่การตรวจ patch script หรือ image CVE หลังแก้ |
| Ponta et al. | direct declaration update; transitive update ผ่าน parent หรือเพิ่ม direct dependency (p. 3191 §3); httpclient และ struts เป็นตัวอย่าง metrics (pp. 3196–3197 §4.2 Figs. 14–15) | เทียบ detection กับ OWASP DC บน 300 Maven projects (§5); ไม่ได้ยืนยัน patch execution success. เกณฑ์ minor-release มีความคลาดเคลื่อนในตัวอย่างตรวจมือ (p. 3205 Table 3) |
| Death Is Not the End | CVE-2021-46828 ใน `openjdk:8-jdk-slim` เป็นตัวอย่าง lineage/EOL (poster graphic p. 3) | วิเคราะห์ historical digests, Dockerfiles และ Trivy scans (poster p. 1 §2); ไม่ตรวจ command หรือ patch proposal. Full paper ยังไม่ได้ตรวจ |

### Mapping ที่เสนอ ยังไม่ใช่กฎ decision

| Research category / procedure | VIPER execution mechanism | สถานะและที่มา |
|---|---|---|
| VIPER สี่ categories ปัจจุบัน | ID เดียวกันทั้งสี่ | `VIPER_EXTENSION`; identity mapping ตาม `PromptConfig`/composer ปัจจุบัน ไม่ได้แปลว่าระบบเลือกเอง |
| Self-Patch targeted APT upgrade | `PACKAGE_CHANGE` | `PAPER_DERIVED` procedure + `VIPER_EXTENSION` mapping; ต้องยืนยัน OS package และ corrected candidate |
| Self-Patch pip install / source build | ยังไม่รองรับใน patch-generation contract | `VIPER_EXTENSION` gap; ไม่ map ไป `DEPENDENCY_CHANGE` โดยเดา |
| Fixing Outside the Box `AdjVer` ใน BOM | `DEPENDENCY_CHANGE` แบบมีเงื่อนไข | `VIPER_EXTENSION`; `Patch` binary อาจ map `ARTIFACT_REPLACEMENT` เฉพาะ artifact ที่ตรวจได้; `AltLib`, `ChgConfig`, `Bypass`, `Re-init` ยังไม่มี mapping ทั่วไป |
| Ponta direct/transitive library version update | `DEPENDENCY_CHANGE` แบบมีเงื่อนไข | `VIPER_EXTENSION`; ต้องมี manifest และ corrected candidate; code status/reachability ไม่ใช่ mechanism |
| Death `EXPLICIT_UPDATE` | `BASE_IMAGE_CHANGE` แบบมีเงื่อนไข | `VIPER_EXTENSION`; ต้องมี original Dockerfile/build context; `IMPLICIT_UPDATE` ต้องการ rebuild mechanism ต่างหาก, `OVERWRITE` ต้องพิสูจน์ fix ใน derived image ก่อน map |

`NoSolu`, EOL และ mitigation ไม่แปลงเป็น patch success. การ map แบบมีเงื่อนไขจะคืน `UNSUPPORTED_MECHANISM` หรือ `INSUFFICIENT_EVIDENCE` จนมีหลักฐานครบและ SA รับรอง rule.

## 2. RD-02 impact matrix: เส้นทางจริง

| Source | พฤติกรรมที่พบ | ผลกระทบที่เสนอ |
|---|---|---|
| `standalone_evidence_collector/service/collector.py:534,848`; `standalone_patch_assist/pipeline.py:70-108,298-354` | Collector สร้าง EvidenceBundle; pipeline ตรวจ bundle ก่อน compose | profile ใช้ snapshot ที่ตรวจแล้ว ไม่เรียก collector เอง; เก็บ target/CVE และ hash เดิม |
| `standalone_patch_assist/cli.py:34-35,96-107,215-225`; `composer.py:769-773` | `--strategy` เป็น required; caller กำหนด strategy และ composer บังคับ control ให้ตรง | เพิ่ม profile entry path แบบแยก โดยคง legacy caller-selected path และ frozen prompt |
| `assembler/core.py:131-177,268-306,898-956` | คำนวณ readiness ให้สี่ strategy แต่เมื่อไม่เลือกจะเป็น `STRATEGY_REQUIRED` | readiness เป็น gate หลังตัดสิน ไม่ใช่ selector |
| `config/prompt_config.py:45-50,239-254,259-303` | `PromptConfig` รับสี่ IDs และตรวจ control | profile result ที่เลือกแล้วจึงสร้าง config; research category ไม่ถูกบังคับเข้า enum นี้ |
| `modules.py:15,32-100,103-150,248-305`; `composer.py:1114-1158` | สาม modules เลือก evidence/definitions หลังรู้ strategy และ compose final prompt/hash | คง `FIX_STRATEGY`, `CONTEXT`, `PROMPT_CONFIG`; research definitions ต้องแยก identity/version และ system selection |
| `composer.py:843-850,1083`; `templates/library.py:12-20`; `response_contracts.py:40-91,650-778` | template, field gate, command recognizer และ response validator ผูกสี่ mechanisms | D ใหม่ต้องขยายทุกจุดพร้อม verification; validator ยังตรวจ target/CVE/evidence/source/script |
| `research/viper_e01/patch_generation.py:22-45,79-120`; `e02_contract.py:14-70`; `e03_static.py:7-65`; `e04_stats.py:9-65`; `e05_workflow.py:43-116` | E01 replay+hash+parser/validator, E02 review contract, E03 static observation, E04 statistics, E05 workflow | เก็บ decision record แยกจาก proposal record; ไม่ตีความ static หรือ planned run เป็นผล inference |
| `src/kalama/remediation/models.py:16-25`; `planner.py:71-102`; `docker_backend.py:147-163` | production planner มี `PatchStrategy` คนละชุดและ executor รองรับบางเส้นทาง; ไม่พบ bridge จาก standalone proposal | ห้ามอ้างว่า profile mechanism จะ execute ใน production ได้จน map และทดสอบจริง |

กรณีทดสอบ offline ที่มีอยู่คือ `vulhub/tomcat:8.5.19`, `CVE-2021-2163`, `openjdk-8-jre-headless` ใน `research/experiments/EXP-01-20261218/test_cases/test_case_manifest.json`. Evidence snapshot เป็น `PARTIAL` และ runtime freshness `UNKNOWN`; รายงานเดิมระบุ 12 runs ยัง `BLOCKED` และไม่มี inference (`research/experiments/EXP-01-20261218/pilot_report.md:3-9`). ใช้เป็น matched snapshot ได้ แต่ห้ามอ้างว่าพร้อม patch หรือได้ผลทดลองแล้ว.

## 3. RD-03 shared decision interface เสนอให้ SA รับรอง

```python
def decide(evidence_bundle, controls) -> DecisionResult: ...

DecisionResult = {
    "profile_id": str, "profile_version": str,
    "definitions_sha256": str, "mapping_sha256": str,
    "research_strategy": str | None,
    "execution_mechanism": str | None,
    "status": str, "reason": str,
    "evidence_references": list[str],
    "missing_requirements": list[str],
    "applied_rule_ids": list[str],
}
```

สถานะที่เสนอ: `SELECTED`, `INSUFFICIENT_EVIDENCE`, `CONFLICTING_EVIDENCE`, `MULTIPLE_ALTERNATIVES`, `UNSUPPORTED_MECHANISM`, `NO_APPLICABLE_REMEDIATION`, `RULES_PENDING`. เฉพาะ `SELECTED` ที่มี research strategy **และ** supported execution mechanism เดียวจึงส่งต่อ composer; สถานะอื่นต้องคืนเหตุผล/หลักฐาน/สิ่งที่ขาดและไม่ fallback. `RULES_PENDING` ใช้จน SA อนุมัติ decision rules. ถ้า caller controls ขัดกับผล profile ให้ปฏิเสธก่อน compose; ไม่เขียนทับ controls.

System เลือก profile และตรวจ EvidenceBundle → `decide` แบบ pure/read-only → ตรวจ mapping และ compatibility → สร้าง `PromptConfig(strategy=execution_mechanism)` → composer เดิมเลือก evidence/สาม modules และประกอบ prompt → response validator เดิม. Profile-specific rules อยู่นอก core composer. Sidecar decision manifest เก็บ profile/version, hashes, applied rules และ prompt hash โดยไม่เปลี่ยน frozen EvidenceBundle/patch-prompt-input/response schema. การแสดง research strategy และ reason ใน final prompt อาจต้องปรับ shared contract/formatter; เสนอให้ SA ตัดสินก่อนแก้.

## 4. Capability gap matrix

| Candidate | Required evidence / applicability | Prompt + contract + execution + verification ที่ยังต้องกำหนด |
|---|---|---|
| pip install ใน existing container | package identity, corrected version, trusted index/artifact, environment ownership, destination | `PACKAGE_CHANGE` definition มี language-managed แต่ `response_contracts.py:40-48,85-90,670-674` รับ package-manager transaction แบบ OS; ต้องมี command recognizer, interpreter/context, output policy, after-state/version check และ human review |
| source build/install ใน existing container | corrected source digest/commit, documented build procedure, dependencies, install destination | ยังไม่มี standalone mechanism/validator; production `FixType.A`/`REBUILD` ไม่ใช่ bridge อัตโนมัติ (`src/kalama/remediation/models.py:10-25`, `planner.py:92-94`). ต้องมี isolated build, integrity/placement verification ก่อน D |
| rebuild จาก original Dockerfile | original Dockerfile, build context, parent image identity/digest, new base provenance, build recipe | `BASE_IMAGE_CHANGE` เป็นการแก้ FROM; implicit rebuild ใช้ FROM เดิม จึงไม่เทียบเท่า. ต้องตรวจ rebuilt lineage, component/CVE after-state และ compatibility |
| OSS source patch / alternate library / config / bypass / re-init | reviewed patch or replacement, usage/API evidence, rollback/data constraints ตาม tactic | หลายประเภทเป็น mitigation หรือ workflow ใหม่; ยังไม่มี command contract/production routing/verification. ห้ามรายงาน success จาก exploitability reduction อย่างเดียว |
| standalone proposal → production execution | binding ของ target/CVE/candidate, human approval, mechanism-to-`PatchStrategy` mapping | production enum คนละชุด; ไม่มี bridge ที่ตรวจแล้ว. ต้องรักษา validation และ confirmation ทุกจุด |

## 5. คำถาม SA และลำดับทำงาน

1. รับรอง paper identity ของ “Ponta et al.” เป็น ESE 2020 ฉบับที่อ้างข้างต้นหรือไม่?
2. ยืนยันว่ารายการ `viper_definitions_reference.json` ที่ยังเขียนว่า draft ส่วนใดเป็นนิยาม baseline ที่อนุมัติแล้ว? Baseline prompt/module hashes ข้างต้นเป็นตัวอ้างอิงปัจจุบัน.
3. Self-Patch: `whole upgrade` เป็นเพียง comparator หรือเป็น research strategy ที่เลือกได้? กฎเลือก APT/pip/source ต้องให้ SA รับรองจาก verified environment evidence.
4. Fixing Outside the Box: ต้องถอด Fig. 2 ทั้ง 44 รายการจากภาพต้นฉบับและให้ SA รับรอง subset/mapping; จะนับ config/bypass เป็น mitigation แยกจาก patch หรือไม่?
5. Ponta: profile นี้ให้ข้อมูล candidate suitability/human review หรือ SA ต้องการ deterministic selector? หากอย่างหลังต้องอนุมัติ VIPER adaptation และ evidence ใหม่; paper ไม่ให้สูตรตัดสินดังกล่าว.
6. Death Is Not the End: ขอ full paper เพื่อยืนยัน page-specific claims; จะอนุมัติ `implicit rebuild` เป็น D ใหม่เมื่อมี original Dockerfile/build context และ verification หรือไม่?
7. รับรอง interface/status, sidecar manifest และ integration boundary ข้างต้นก่อนเปลี่ยน shared contracts.

ลำดับแนะนำ: ยืนยัน source/definitions และ Fig. 2 → รับรอง RD-03 และกฎ VIPER ขั้นต่ำ → RD-04 ทดสอบ legacy frozen prompt กับ profile path บน snapshot/image เดียว → รับรอง profile rules ทีละตัว → audit D และ verification → matched pilot ที่ผ่าน SA protocol แล้วจึงเริ่ม inference. หยุดก่อน alternative profiles จน VIPER baseline ผ่าน gate.

## 6. การรักษา baseline และการตรวจ

สร้าง [source backup](source_backup_20261220.tar.gz) และ [manifest](source_backup_20261220.sha256.json) จาก source ปัจจุบัน 288 ไฟล์; อ่านกลับจาก archive แล้วตรวจ SHA-256 ทุกไฟล์ตรงกับ manifest. Archive SHA-256: `01d81c136ce45114eef7aec2a889a80b6083bc2df03c0dbfd0b2fc35dd3baa36`. Frozen prompt ที่ `research/viper_ra_runs/sa-offline-candidate-20261217T204100Z/generation/final_prompt.txt` มี SHA-256 `371a8cba744b5d494186c0d0276828aa7f14c8cda9d5adf2fe0bff61fc4a4806`; test-case evidence/controls hashes ตรงกับ `test_case_manifest.json`. Working tree มี staged renames และ untracked files ก่อนงานนี้; ไม่แตะต้องหรือเขียนทับ.

ตรวจ syntax ของ `definitions.json` ทั้งห้าไฟล์ด้วย `python3 -m json.tool`: ผ่านทั้งหมด.

ยังไม่รัน regression suite, container, vulnerability scan, generated script หรือ inference เพราะรอบนี้เป็นนิยาม/architecture proposal. Technical acceptance gate ของ RD-04 และ human review ของผลวิจัยยัง `PENDING`.
