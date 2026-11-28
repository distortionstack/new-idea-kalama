# VIPER / Kalama: System Pipeline Flow

เอกสารนี้อธิบาย flow ที่ระบบทำงานจริงจาก source ปัจจุบันของ VIPER (package เดิมชื่อ `kalama`) สำหรับ **authorized, isolated lab containers** เท่านั้น โดย pipeline เป็น state-driven: ทุกช่วงบันทึก `RunState` และ artifact แบบมี schema + SHA-256 ก่อนให้ stage ถัดไปใช้งาน

สำหรับรายละเอียดระดับ field/data lineage ตั้งแต่ Resolver ถึง Patch ดู [RESOLVER_TO_PATCH_DEEP_DIVE_TH.md](RESOLVER_TO_PATCH_DEEP_DIVE_TH.md)

## ภาพรวม

```mermaid
flowchart TD
    A["viper run --image IMAGE"] --> B["สร้าง RunState และ RUN_ID"]
    B --> C["Step 2: Target Scan\nสร้าง target ก่อน patch + Trivy report"]
    C --> D["ตรวจ schema / SHA-256\nบันทึก TRIVY_BEFORE"]
    D --> E["Step 3: Prioritization\nจัดอันดับ CVE / Top-30"]
    E --> F["ตรวจ schema / SHA-256\nบันทึก TOP30_BEFORE"]
    F --> G["PAUSED: STEP_4_RESOLVER"]

    G --> H["viper continue RUN_ID"]
    H --> I["Step 4A: Resolver\nค้นหา Metasploit candidates\nเก็บ evidence / knowledge / optional LLM guidance"]
    I --> J{"ค่าที่ใช้ execute\nได้รับการยืนยันครบหรือไม่?"}
    J -- "ไม่ครบ" --> K["WAITING_FOR_USER_INPUT\nAttack Form"]
    K --> L["มนุษย์ review / confirm หรือ skip\nviper submit-attack-form"]
    L --> J
    J -- "ครบหรือถูก skip แล้ว" --> M["PAUSED: STEP_4_RESOLVER\nready for Before Exploit"]

    M --> N["viper continue RUN_ID"]
    N --> O["Step 4B: Before Exploit\nvalidate environment + execute approved config\nclassify with oracle"]
    O --> P["ATTACK_BEFORE"]
    P --> Q["PAUSED: STEP_5_PATCH"]

    Q --> R["viper continue RUN_ID"]
    R --> S["Step 5A: Patch Planning\nใช้ confirmed impact + Top-30 + Trivy before"]
    S --> T{"Patch plan พร้อม execute?"}
    T -- "ไม่พร้อม" --> U["WAITING_FOR_USER_INPUT\nPatch Form"]
    U --> V["มนุษย์ confirm strategy/version/source/command\nviper submit-patch-form"]
    V --> T
    T -- "พร้อม" --> W["PAUSED: STEP_5_PATCH_EXECUTION"]

    W --> X["viper continue RUN_ID"]
    X --> Y["Step 5B: Patch Execution\npatch workspace / validate / build image\ncreate victim-after-RUN_ID"]
    Y --> Z["PAUSED: STEP_6_AFTER_SCAN"]
    Z --> AA["viper continue RUN_ID"]
    AA --> AB["Step 6: After Scan\nTrivy patched image + compare remediation"]
    AB --> AC["PAUSED: STEP_7_REEXPLOIT"]
    AC --> AD["viper continue RUN_ID"]
    AD --> AE["Step 7: Re-exploit\nreplay invariant approved configuration"]
    AE --> AF["PAUSED: STEP_8_EVALUATION"]
    AF --> AG["viper continue RUN_ID"]
    AG --> AH["Step 8: Evaluation\ndataset + metrics + run summary"]
    AH --> AI["COMPLETED"]
```

> `viper` คือ CLI หลัก; `python -m kalama` / `kalama` ยังรองรับเพื่อ compatibility. คำสั่ง `continue` ตั้งใจให้เรียก stage เดียวต่อครั้ง ไม่ใช่ loop วิ่งจนจบทั้ง pipeline.

## 1. Lifecycle และจุดหยุด

```mermaid
stateDiagram-v2
    [*] --> INITIALIZING
    INITIALIZING --> RUNNING: run
    RUNNING --> PAUSED: stage สำเร็จและรอ stage ถัดไป
    RUNNING --> WAITING_FOR_USER_INPUT: Form ต้องได้รับการยืนยัน
    WAITING_FOR_USER_INPUT --> WAITING_FOR_USER_INPUT: submitted form ยังมี field ที่ unresolved
    WAITING_FOR_USER_INPUT --> PAUSED: form ยืนยันครบ / entry ถูก skip
    PAUSED --> RUNNING: continue (exactly one stage)
    RUNNING --> FAILED_FATAL: integrity / backend / execution failure
    FAILED_FATAL --> PAUSED: retry เฉพาะ failure ที่รองรับ
    PAUSED --> COMPLETED: Step 8 สำเร็จ
    COMPLETED --> [*]
```

สถานะสำคัญ:

- `PAUSED` — stage ถัดไปพร้อมให้เรียก `viper continue RUN_ID`.
- `WAITING_FOR_USER_INPUT` — ระบบสร้าง form แล้ว ต้องใช้ `submit-attack-form` หรือ `submit-patch-form`; `continue` เพียงอย่างเดียวจะไม่ข้าม human gate.
- `FAILED_FATAL` — pipeline หยุดพร้อม error record; retry ได้เฉพาะ path ที่ implementation รองรับ.
- `COMPLETED` — Step 8 สร้าง evaluation artifacts และ run summary เสร็จแล้ว.

## 2. Entry point: Step 2 และ Step 3

`viper run --image IMAGE` สร้าง `RUN_ID` และ state file ที่ `output/state/run_RUN_ID.json` จากนั้นทำสอง stage แรกภายในการเรียกครั้งเดียว

```mermaid
flowchart LR
    I["Image reference"] --> S2
    subgraph S2["STEP_2_TARGET_SCAN"]
      T["สร้าง/ตรวจ target ที่แยกใน kalama-net"] --> TS["Trivy scan"]
      TS --> TB["TRIVY_BEFORE\noutput/trivy/before/"]
    end
    TB --> V1["verify SHA-256 + schema=2"]
    V1 --> S3
    subgraph S3["STEP_3_PRIORITIZATION"]
      P["parse Trivy findings"] --> R["enrich/rank CVEs\nEPSS, KEV, CVSS when available"]
      R --> T30["TOP30_BEFORE\nkalama.prioritization/v1\noutput/scoring/before/"]
    end
    T30 --> V2["verify SHA-256 + schema"]
    V2 --> Pause["PAUSED / STEP_4_RESOLVER"]
```

สิ่งที่ผูกกับ state ในช่วงนี้:

- identity และ facts ของ before target (เช่น container/IP/image identity)
- `TRIVY_BEFORE` — raw scanner artifact
- `TOP30_BEFORE` — CVE ที่ผ่านการจัดอันดับ; Resolver รับเฉพาะ artifact นี้หลังตรวจ integrity แล้ว

หาก Step 2 หรือ 3 คืนผลไม่ครบ, artifact path/schema/hash ไม่ถูกต้อง, หรือ executor โยน error ระบบบันทึก `FAILED_FATAL` ที่ stage นั้น แทนการไหลต่อด้วยข้อมูลที่เชื่อถือไม่ได้

## 3. Step 4A: Resolver, evidence และ Attack Form

Resolver อ่าน `TOP30_BEFORE` ที่ตรวจ SHA-256 แล้ว, ใช้ facts ของ target, และ interrogate metadata ของ Metasploit จาก `msf-resolver-host` เพื่อสร้าง candidate และ Attack Form

```mermaid
flowchart TD
    Top["verified TOP30_BEFORE"] --> Parse["parse ranked CVEs"]
    Facts["canonical target facts"] --> Resolve
    Parse --> Resolve["Resolver / module discovery"]
    Resolve --> RA["RESOLVER_BEFORE\nresolver artifact"]
    Resolve --> KH["optional compatible\nknowledge hits"]
    Resolve --> EP["Evidence pack\nสำหรับ field ที่ unresolved"]
    EP --> LLM{"LLM Assist enabled\nและ evidence เพียงพอ?"}
    LLM -- yes --> GP["provider proposal"]
    GP --> GV["deterministic validator"]
    GV --> LG["LLM_GUIDANCE\nข้อเสนอเท่านั้น"]
    LLM -- no --> AF
    LG --> AF["Attack Form revision"]
    RA --> AF
    KH --> AF
    AF --> Decision{"ทุก entry พร้อม\nหรือ skipped?"}
    Decision -- no --> Wait["WAITING_FOR_USER_INPUT: ATTACK_FORM"]
    Decision -- yes --> Ready["Resolver SUCCEEDED\nPAUSED for Before Exploit"]
```

### LLM Assist ไม่ใช่ทาง bypass

LLM เป็น optional assist เท่านั้นและไม่ยืนยัน form หรือสั่ง execute เอง โดย validator ยอมรับเฉพาะ proposal ที่ bind กับ `run_id`, `cve_id`, evidence digest (และ candidate/field-evidence digest เมื่อมี) พร้อม evidence references ที่อยู่ใน pack จริง

ตาม policy ของระบบ ฟิลด์ attack ที่ LLM เสนอได้มีเท่านั้นคือ `target`, `targeturi`, `rport`, และ `payload`. ข้อเสนอที่ผ่านเป็นเพียง suggestion ให้ปรากฏใน form; ไม่สามารถ overwrite ค่าที่ resolved/confirmed ได้ และยังต้องผ่าน deterministic validation กับ human confirmation เสมอ

### Human gate: Attack Form

เมื่อมี CVE ที่รอ user ระบบเป็น `WAITING_FOR_USER_INPUT` และสร้าง `ATTACK_FORM`. ผู้ใช้ต้อง review แล้ว submit snapshot ใหม่:

```bash
viper submit-attack-form RUN_ID EDITED_COPY.yaml
```

Submission ถูกตรวจ schema, run/phase/revision, CVE/field ที่แก้ไขได้, module/target/options/payload และ binding ของ target. หากยัง unresolved ระบบออก form revision ถัดไปและคงสถานะ `WAITING_FOR_USER_INPUT`; ไม่มีการ execute จากค่าที่ model เดาหรือค่าที่ยังไม่ confirm.

## 4. Step 4B: Before Exploit

หลัง Resolver สำเร็จ, `continue` ทำ Before Exploit โดยใช้เฉพาะ config ที่ canonical form ยืนยันแล้ว

```mermaid
flowchart TD
    C["EXPLOIT_CONFIG_BEFORE\nfrom confirmed Attack Form"] --> E["ตรวจ environment / target binding"]
    E --> M{"Metasploit backend\navailable?"}
    M -- no --> F["FAILED_FATAL\nMSF_BACKEND_UNAVAILABLE"]
    M -- yes --> A["execute approved protocol\ncheck-only / check-first / check-then-exploit"]
    A --> O["oracle classifies result"]
    O --> AR["ATTACK_BEFORE"]
    AR --> P["PAUSED: STEP_5_PATCH\nPATCH_PLAN_REQUIRED"]
```

แต่ละ CVE อาจถูกจัดเป็น เช่น `EXPLOIT_SUCCEEDED`, `USER_CONFIRMED_IMPACT`, `EXPLOIT_FAILED`, `CHECK_ONLY`, `INCONCLUSIVE`, `NOT_EXECUTED` หรือ `USER_SKIPPED`. การมี output จาก Metasploit ไม่เท่ากับ exploit สำเร็จโดยอัตโนมัติ — การประเมินใช้ oracle/evidence ของ attempt.

## 5. Step 5: Patch planning และ Patch execution

Patch Planning เลือก target remediation จาก `ATTACK_BEFORE` เฉพาะ CVE ที่มี `EXPLOIT_SUCCEEDED` หรือ `USER_CONFIRMED_IMPACT`, แล้ว bind กลับไปยัง `TOP30_BEFORE` และ `TRIVY_BEFORE` เดิม

```mermaid
flowchart TD
    AB["ATTACK_BEFORE"] --> Filter["เลือก confirmed-impact CVEs"]
    T30["TOP30_BEFORE"] --> Plan
    TB["TRIVY_BEFORE"] --> Plan
    Filter --> Plan["Patch Plan + remediation discovery"]
    Plan --> PP["PATCH_PLAN"]
    PP --> D{"ทุก action พร้อม execute?"}
    D -- no --> PF["PATCH_FORM\nWAITING_FOR_USER_INPUT"]
    PF --> Submit["submit-patch-form"]
    Submit --> PP
    D -- yes --> PE["PATCH_EXECUTION"]
    PE --> W["workspace หรือ prebuilt replacement"]
    W --> VC["execute + validation command"]
    VC --> IMG["commit patched image\nsource image ต้องยังอยู่"]
    IMG --> AT["create victim-after-RUN_ID\non kalama-net"]
    AT --> PR["PATCH_RESULT\nPAUSED: STEP_6_AFTER_SCAN"]
```

Patch Form เป็น human gate ที่ยืนยันข้อมูลอย่าง strategy, target version/source/checksum, command, validation command และ execution target ตาม action. Patch Execution จะ:

1. ตรวจ `PATCH_PLAN` และ source image identity ก่อนเริ่ม
2. ทำ action ที่ confirmed และพร้อม execute ใน workspace หรือใช้ prebuilt replacement
3. รัน validation command เมื่อ action ต้องใช้
4. สร้าง image ใหม่ที่ต้องไม่ใช่ source image เดิม และตรวจว่า source ยังถูกเก็บไว้
5. สร้าง after target ชื่อ `victim-after-RUN_ID` ใน `kalama-net`
6. บันทึก immutable `PATCH_RESULT` พร้อมหมายเลข attempt

ถ้า patch action/validation/identity check ผิดพลาด, ระบบบันทึก Patch Result ของ attempt นั้นและหยุดที่ `FAILED_FATAL`; `viper retry` รองรับเฉพาะ recovery ที่กำหนดไว้ เช่น edit plan หรือ same plan ตามสาเหตุ

## 6. Step 6–8: พิสูจน์ผลหลัง patch

```mermaid
flowchart LR
    PR["PATCH_RESULT + after target"] --> S6
    subgraph S6["STEP_6_AFTER_SCAN"]
      I["ตรวจ identity ของ patched image\nและ after container"] --> T["Trivy scan patched image"]
      T --> TA["TRIVY_AFTER"]
      TA --> C["compare before/after\nREMEDIATION_SCAN_RESULT"]
    end
    S6 --> S7
    subgraph S7["STEP_7_REEXPLOIT"]
      R["ตรวจ integrity ของ patch + scan artifacts"] --> Replay["replay exploit config\nโดยรักษา invariant configuration"]
      Replay --> AA["EXPLOIT_CONFIG_AFTER + ATTACK_AFTER"]
      AA --> RR["REMEDIATION_RESULT"]
    end
    S7 --> S8
    subgraph S8["STEP_8_EVALUATION"]
      E["รวม evidence จากก่อน/หลัง"] --> DS["EVALUATION_DATASET"]
      DS --> MT["EVALUATION_METRICS"]
      MT --> RS["RUN_SUMMARY"]
    end
    RS --> Done["COMPLETED"]
```

### Step 6 — After Scan

ตรวจว่า `PATCH_RESULT`, state และ after target อ้างถึง patched image เดียวกัน และ patched image ต้องต่างจาก before image ก่อนสแกน Trivy อีกครั้ง จากนั้นเปรียบเทียบ scoped remediation targets เพื่อสร้าง `TRIVY_AFTER` และ `REMEDIATION_SCAN_RESULT` แล้วจึงไป Step 7

### Step 7 — Re-exploit

โหลดและตรวจ integrity ของ Patch Plan/Result และ after-scan artifacts, สร้าง config replay ที่ต้องรักษา configuration invariant จาก execution เดิม แล้วทำ attempt กับ after target. ผลถูกเขียนเป็น `EXPLOIT_CONFIG_AFTER`, `ATTACK_AFTER` และ `REMEDIATION_RESULT`; ไม่ตีความ scanner result เพียงอย่างเดียวว่า remediation สำเร็จ

### Step 8 — Evaluation

รวม evidence ก่อนและหลังเป็น dataset, คำนวณ metrics, สร้าง summary และเปลี่ยน run เป็น `COMPLETED`. Artifact หลักคือ `EVALUATION_DATASET`, `EVALUATION_METRICS` และ `RUN_SUMMARY`.

## 7. Artifact / state contract

```mermaid
flowchart TD
    RS["RunState\noutput/state/run_RUN_ID.json"]
    RS --> A1["artifact reference\npath + SHA-256 + schema + producer stage"]
    A1 --> B1["TRIVY_BEFORE"]
    A1 --> B2["TOP30_BEFORE"]
    A1 --> B3["Resolver / forms / configs"]
    A1 --> B4["Attack / Patch / After Scan"]
    A1 --> B5["Re-exploit / Evaluation"]
    B1 --> Gate["next stage verifies\nfile + SHA-256 + schema + run/phase"]
    B2 --> Gate
    B3 --> Gate
    B4 --> Gate
    B5 --> Gate
```

`RunState` เป็น canonical control plane: เก็บ current stage, run status, target identity/facts, CVE summaries, artifact references, warnings และ errors. Artifact เป็น data plane ที่ stage ถัดไปต้องตรวจ reference ก่อนใช้ จึงลดความเสี่ยงจากไฟล์ถูกแก้, artifact ข้าม run/phase, หรือข้อมูลเก่าปะปน

## 8. คำสั่ง operator แบบย่อ

```bash
# เริ่ม: ทำ Step 2 + 3 แล้วหยุด
viper run --image IMAGE

# ดู state / path ของ form และ artifact
viper status RUN_ID

# เดิน stage ถัดไปได้เพียงหนึ่ง stage ต่อครั้ง
viper continue RUN_ID

# ผ่าน human gate
viper submit-attack-form RUN_ID EDITED_ATTACK_FORM.yaml
viper submit-patch-form RUN_ID EDITED_PATCH_FORM.yaml

# recovery เฉพาะกรณีที่ระบบรองรับ
viper retry RUN_ID --edit-plan
viper retry RUN_ID --same-plan
```

## 9. Security invariants ที่ flow นี้รักษา

- LLM output เป็น **suggestion** ไม่ใช่ confirmation และไม่ execute เอง
- ก่อน exploit/re-exploit ต้องมี human-confirmed configuration หรือ explicit skip
- ทุก stage ใช้ state/artifact ที่ตรวจ integrity ไม่ไหลต่อจาก output ดิบโดยตรง
- target before/after ถูก bind กับ image/container identity และใช้งานใน isolated `kalama-net`
- Patch Planning ใช้ confirmed impact เป็น remediation target; ไม่ patch จากการคาดเดา
- scanner success, HTTP success, Metasploit completion text และ empirical exploit success เป็นคนละสัญญาณ และระบบเก็บผลแยกเป็น provider/gate/validator หรือ attempt/oracle ตามบริบท
