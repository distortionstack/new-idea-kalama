# VIPER / Kalama: Form Provenance Deep Dive

เอกสารนี้ตอบตรง ๆ ว่า `Attack Form` และ `Patch Form` เอาข้อมูลจากไหน, ใครเติมช่องไหน, form ถูกสร้างอย่างไร, submission ถูกนำกลับเข้า pipeline อย่างไร และอะไรที่ผู้ใช้/LLM แก้ไม่ได้

## อ่านส่วนนี้ก่อน: Form คือใบตรวจงาน ไม่ใช่คำสั่ง execute

มองระบบเป็นโต๊ะทำงานที่มีเอกสารสามชุด:

1. **หลักฐานต้นทาง** — scanner, target runtime, Metasploit และผลทดสอบสร้างข้อมูลจริง
2. **Form สำหรับตรวจ** — ระบบคัดข้อมูลมาแสดง พร้อมค่าที่แนะนำ แต่ยังไม่อนุญาตให้ execute
3. **Canonical artifact** — ระบบสร้างหลังมนุษย์ยืนยันและ validator ตรวจผ่าน Executor อ่านชุดนี้เท่านั้น

```mermaid
flowchart LR
    E["หลักฐานจริง"] --> G["ระบบสร้าง Form"]
    G --> F["Form ต้นฉบับ\nread-only + suggested + confirmed"]
    F --> H["มนุษย์แก้สำเนา\nเติม confirmed"]
    H --> S["submit form"]
    S --> V{"validator ตรวจผ่าน?"}
    V -- no --> N["สร้าง Form revision ถัดไป\nหรือแจ้ง error"]
    V -- yes --> C["Canonical config / plan"]
    C --> X["Executor"]
```

คำสำคัญมีสามคำ:

- `read-only` — หลักฐาน ระบบใช้ตรวจว่ามีคนแก้ข้อมูลต้นทางหรือไม่
- `suggested` — ค่าที่ระบบ, Knowledge หรือ LLM เสนอ ยัง execute ไม่ได้
- `confirmed` — ค่าที่ operator ยืนยัน ระบบนำไปตรวจและสร้าง canonical artifact

ตัวอย่าง:

```yaml
targeturi:
  suggested: /orders/3
  confirmed: null
```

ความหมาย: ระบบคิดว่า `/orders/3` น่าจะถูก แต่ยังไม่ใช้ค่านี้ จน operator ใส่:

```yaml
targeturi:
  suggested: /orders/3
  confirmed: /orders/3
```

การ copy ค่าไม่ได้ทำให้ผ่านทันที Validator ยังตรวจ type, allowlist, target binding และ field requirements

## ภาพง่าย: Attack Form ทำอะไร

Attack Form ตอบคำถามเดียว:

> “ถ้าจะทดสอบ CVE นี้กับ container นี้ ต้องใช้ Metasploit แบบไหน และ operator ยืนยันค่าหรือยัง?”

```mermaid
flowchart TD
    CVE["Top-30 บอก CVE และ package"] --> R["Resolver"]
    TARGET["Target facts บอก IP, port, image"] --> R
    MSF["Metasploit บอก module, target, payload, defaults"] --> R
    R --> FORM["Attack Form"]
    KNOW["Knowledge เติม suggestion ที่เคย validate"] --> FORM
    LLM["LLM เติม suggestion\nเฉพาะ 4 fields"] --> FORM
    FORM --> HUMAN["Operator confirm หรือ skip"]
    HUMAN --> VALIDATE["Config validator"]
    VALIDATE --> CONFIG["EXPLOIT_CONFIG_BEFORE"]
    CONFIG --> TEST["Before Exploit"]
```

ใครเติมอะไร:

- Top-30 เติม CVE, rank และ package occurrence
- Target inspection เติม container, image, IP และ ports
- Metasploit เติม candidate modules, targets, defaults และ payload allowlist
- Resolver ประกอบข้อมูลทั้งหมดเป็น `ExploitConfig`
- Knowledge/LLM เติมได้เฉพาะ suggestion ไม่เติม confirmation
- Operator เติม `confirmed` หรือเลือก skip
- Validator ตัดสินว่า config พร้อม execute หรือยัง
- Attack executor ไม่อ่าน Form โดยตรง มันอ่าน `EXPLOIT_CONFIG_BEFORE`

ตัวอย่าง `RPORT`:

- Target ฟัง port `8080`
- Module default เป็น `8080`
- มี runtime port เดียว
- ระบบ auto-confirm `RPORT=8080` ได้ เพราะหลักฐานสองแหล่งตรงกัน

ถ้า Target ฟัง `8080` และ `8443`, ระบบไม่รู้ว่า module ต้องยิง port ไหน ระบบใส่ suggestion หรือปล่อย unresolved แล้วให้ operator confirm

## ภาพง่าย: Patch Form ทำอะไร

Patch Form ตอบคำถามเดียว:

> “CVE ที่พิสูจน์ impact แล้ว ต้องแก้ package ไหน ด้วย version/source/strategy อะไร และ operator ยืนยันหรือยัง?”

```mermaid
flowchart TD
    ATTACK["ATTACK_BEFORE\nเลือกเฉพาะ confirmed impact"] --> PLAN["Patch Planner"]
    TOP["Top-30 บอก package, installed version, fixed versions"] --> PLAN
    DISC["Remediation discovery\nหา version/source/strategy"] --> PLAN
    KNOW["Knowledge เติมช่องว่าง"] --> PLAN
    PLAN --> FORM["Patch Form"]
    FORM --> HUMAN["Operator confirm หรือ skip action"]
    HUMAN --> VALIDATE["Patch validator"]
    VALIDATE --> PATCHPLAN["Canonical PATCH_PLAN"]
    PATCHPLAN --> EXEC["Patch Execution"]
```

ใครเติมอะไร:

- `ATTACK_BEFORE` เลือกเฉพาะ CVE ที่มี `EXPLOIT_SUCCEEDED` หรือ `USER_CONFIRMED_IMPACT`
- Top-30 เติม package, installed version และ scanner fixed versions
- Remediation discovery เสนอ target version, source, fix type และ strategy
- Knowledge เติม candidate field ที่ discovery ยังไม่มี
- Operator ยืนยัน version/source/strategy/command หรือ skip action
- Validator ตรวจว่า action มีข้อมูลครบตาม strategy
- Patch executor ไม่อ่าน Form โดยตรง มันอ่าน canonical `PATCH_PLAN`

ตัวอย่าง:

```text
พบ impact: CVE-2024-XXXX
package: example-lib 1.0
scanner fixed version: 1.2
discovery suggestion: upgrade เป็น 1.2 ด้วย PACKAGE_MANAGER
```

ระบบสร้าง Patch Form โดยใส่ `1.2` และ `PACKAGE_MANAGER` ใน `suggested`. Operator ต้องยืนยัน target version, trusted source และ strategy. ถ้า strategy ต้องใช้ command Operator ต้องใส่ command ด้วย

## ความต่างของสอง Form แบบสั้น

| คำถาม | Attack Form | Patch Form |
|---|---|---|
| ใช้ทำอะไร | ยืนยันวิธีทดสอบช่องโหว่ | ยืนยันวิธีแก้ช่องโหว่ |
| input หลัก | Top-30 + target facts + MSF metadata | Attack result + Top-30 occurrences + remediation discovery |
| output หลังผ่าน | `EXPLOIT_CONFIG_BEFORE` | executable `PATCH_PLAN` |
| LLM production | เสนอได้ 4 attack fields | hook มี แต่ production runtime ยังไม่ได้ wire |
| ใครยืนยัน | operator | operator |
| executor อ่าน Form ไหม | ไม่อ่าน | ไม่อ่าน |

## จำ flow นี้อันเดียวพอ

```mermaid
flowchart LR
    DATA["ข้อมูลจริง"] --> SUGGEST["ระบบเสนอ"]
    SUGGEST --> CONFIRM["มนุษย์ยืนยัน"]
    CONFIRM --> CHECK["ระบบตรวจ"]
    CHECK --> CANONICAL["สร้าง canonical artifact"]
    CANONICAL --> EXECUTE["ค่อย execute"]
```

ส่วนต่อจากนี้ลงรายละเอียดระดับ field, function และ revision

## 1. สรุปก่อน: ใครเป็นคนเติมอะไร

| Actor | Attack Form | Patch Form |
|---|---|---|
| deterministic system | สร้าง form, ใส่ default/suggestion/evidence และ auto-confirm target facts ที่พิสูจน์ได้ | สร้าง form จาก Patch Plan, ใส่ package/scanner/discovery suggestion |
| compatible knowledge | เติม suggestion เฉพาะช่อง unresolved โดยไม่ทับ deterministic value | เติม candidate field ที่ deterministic discovery ยังว่าง |
| LLM Assist | เสนอได้เฉพาะ `target`, `targeturi`, `rport`, `payload`; ไม่เติม `confirmed` | มี optional hook แต่ production runtime ปัจจุบันไม่ได้ wire |
| operator/human | แก้สำเนา YAML และใส่ `confirmed`; หรือ explicit skip พร้อม reason | ใส่ `confirmed`, command/source/strategy หรือ skip action พร้อม reason |
| confirmation orchestrator | ตรวจ form, apply เฉพาะค่าที่อนุญาต, validate ใหม่, สร้าง canonical config | ตรวจ form, apply เฉพาะค่าที่อนุญาต, validate plan ใหม่, สร้าง canonical plan revision |
| executor | ไม่เติม form; อ่าน canonical config/plan หลัง human gate ผ่าน | ไม่เติม form; execute เฉพาะ canonical ready plan |

```mermaid
flowchart LR
    SYS["System\ndefault + evidence + suggested"] --> F["Generated Form"]
    KNOW["Compatible knowledge\nsuggested only"] --> F
    LLM["Validated LLM proposal\nsuggested only"] --> F
    F --> COPY["Operator copies/edits YAML"]
    COPY --> CONF["explicit confirmed values"]
    CONF --> SUB["submit-*-form"]
    SUB --> VAL["deterministic validation"]
    VAL --> CAN["Canonical config/plan"]
    CAN --> EXEC["Executor"]
```

ไม่มี component ใดอ่าน suggestion แล้ว execute ตรง ๆ. `suggested` คือข้อมูลช่วยตัดสินใจ; `confirmed` คือ input จาก human submission; canonical config/plan หลัง validation เท่านั้นที่ executor อ่าน

---

## 2. Attack Form: แหล่งข้อมูลต้นทาง

Attack Form เป็น projection จาก `Step4Analysis`. ต่อ CVE มี object หลักหกก้อน:

```mermaid
flowchart TD
    T30["TOP30_BEFORE\nrank + CVE + occurrences"] --> A["Step4Analysis"]
    TF["RunState target facts\nimage/container/network/IP/ports"] --> A
    MSF["MSF discovery/ranking\nmodules/options/targets/payloads"] --> A
    CFG["ExploitConfig\nvalue/source/status/required"] --> A
    V["ConfigValidationResult\ninput reasons"] --> A
    K["Compatible knowledge"] --> G["guidance_by_cve"]
    L["Validated LLM outcomes"] --> G
    A --> FORM["attack_form()"]
    G --> FORM
    FORM --> YAML["attack_form_RUN_ID_rN.yaml"]
```

ข้อมูลแต่ละกลุ่ม:

- `TOP30_BEFORE` ให้ rank, CVE ID และ occurrence lineage
- target facts ให้ canonical container/image/network/IP/ports
- MSF discovery ให้ candidate modules, rank evidence, targets, option schemas/defaults และ payload allowlist
- `ExploitConfig` ให้ effective value, suggested value, field source, confirmation status และ required flag
- validator ให้ `input_reasons` ว่ายังขาดอะไร
- compatible knowledge/validated LLM ให้ suggestion เฉพาะ field ที่ eligible และ unresolved

Source: `src/kalama/resolution/orchestrator.py:170-229`, `src/kalama/resolution/artifacts.py:44-181`

## 3. Attack Form ถูกสร้างทีละขั้นอย่างไร

```mermaid
sequenceDiagram
    participant O as ResolverOrchestrator
    participant A as Step4Analysis
    participant B as attack_form builder
    participant W as artifact writer
    participant S as RunState

    O->>A: analyze every ranked CVE
    O->>O: merge knowledge + validated LLM guidance
    O->>O: publish RESOLVER_BEFORE
    alt analysis.needs_form
      O->>B: attack_form(analysis, revision=1, resolver SHA, guidance)
      loop every CVE
        B->>B: include only waiting/unresolved config
        B->>B: require exploit/ or auxiliary/ module
        B->>B: project config/evidence into YAML fields
        B->>B: overlay guidance into suggested only
      end
      B-->>O: form object
      O->>W: atomic YAML write
      W-->>O: form SHA-256
      O->>O: read YAML back and compare object/hash
      O->>S: record ATTACK_FORM reference
      O->>S: WAITING_FOR_USER_INPUT / ATTACK_FORM
    else no form needed
      O->>S: Resolver SUCCEEDED
    end
```

`analysis.needs_form` เป็นจริงเมื่อมี CVE status `WAITING_FOR_USER_INPUT` หรือ `UNRESOLVED_CONFIG` และมี config/validation ให้ review. Form builder กรองอีกชั้นว่าต้องมี module path ขึ้นต้น `exploit/` หรือ `auxiliary/`

Source: `src/kalama/resolution/models.py:52-65`, `src/kalama/resolution/artifacts.py:158-181`, `src/kalama/resolution/orchestrator.py:303-329`

## 4. Attack Form: provenance ราย field

Form ใช้ helper `_value_projection()` แปลง `ExploitValue` เป็น:

```yaml
default: MODULE_OR_SCHEMA_DEFAULT
suggested: VALUE_OR_NULL
confirmed: VALUE_ONLY_IF_ALREADY_CONFIRMED
source: TARGET_FACT | MODULE_DEFAULT | MODULE_RANKING | ...
confirmation_status: AUTO_CONFIRMED | HUMAN_CONFIRMED | SUGGESTED | UNRESOLVED
required: true | false
```

| Form field | ข้อมูลมาจากไหน | ใครเติม `suggested` | ใครเติม `confirmed` |
|---|---|---|---|
| `rank` | `TOP30_BEFORE` | system | read-only |
| `input_reasons` | `validate_exploit_config()` issues | system | read-only |
| `module.candidates[]` | MSF discovery + ranking | system พร้อม score/evidence | read-only evidence |
| `module.suggested` | single/top-ranked candidate | system | operator เลือกได้เฉพาะ discovered candidate; single candidate อาจ auto-confirm ก่อน form |
| `target.index/name` | live MSF target details/default | system/validated LLM | operator; ต้อง match target list |
| `targeturi` | module default/deterministic hint | system/knowledge/validated LLM | operator |
| `module_options` | live MSF module option schema/defaults | system | operator; เฉพาะ known options/type ถูกต้อง |
| `payload.compatible[]` | live compatible payload discovery | system read-only allowlist | read-only evidence |
| `payload.suggested` | knowledge/validated LLM หรือ existing config | system assist | operator; ต้องอยู่ allowlist |
| `payload_options` | live payload introspection หลังเลือก payload | system | operator; required options ต้องครบ |
| `preconditions` | canonical config | system | operator ยืนยันค่าที่อนุญาต |
| `pre_attack` | canonical config | system | operator ยืนยันค่าที่อนุญาต |
| `execution_protocol` | module capability + Resolver policy | system suggestion | operator ต้อง set `confirmed: true` และ mode ที่รองรับ |
| `environment.rhosts` | canonical target IP | system auto-confirm | read-only; submission เปลี่ยนไม่ได้ |
| `environment.rport` | module default + runtime ports | system/knowledge/validated LLM | operator; integer 1–65535 |
| `environment.lhost` | MSF container IP on target network | system suggestion | operator |
| `guidance` | LLM provider/validator outcome | system audit projection | read-only |
| `decision` | empty review control | ไม่มี suggestion | operator ใส่ `skip` + reason |

Source: `src/kalama/resolution/artifacts.py:57-155`, `src/kalama/resolution/submission.py:142-327`

## 5. Guidance overlay เติม form อย่างไร

Builder สร้าง form จาก deterministic config ก่อน แล้วค่อย overlay `guidance_by_cve`:

```mermaid
flowchart TD
    BASE["ExploitConfig projection"] --> C{"destination.confirmed is null?"}
    C -- no --> KEEP["keep confirmed value"]
    C -- yes --> G{"accepted suggestion exists?"}
    G -- no --> ORIG["keep original suggestion/unresolved"]
    G -- yes --> OVR["replace suggested\nstatus=SUGGESTED"]
    OVR --> AUDIT["attach guidance metadata"]
```

Overlay รองรับ `payload`, `targeturi`, `rport`, `target`. มันไม่แก้ `confirmed`. Knowledge suggestions ถูก merge เข้า `guidance_by_cve` ก่อน และถ้า knowledge มี compatible value ฟิลด์เดียวกัน LLM outcome ถูก filter ออกเพราะ knowledge มี precedence

Source: `src/kalama/resolution/orchestrator.py:189-229`, `src/kalama/resolution/artifacts.py:132-154`

## 6. ใครแก้ Attack Form และแก้แบบไหน

ระบบสร้าง canonical form แล้ว CLI/status แนะนำให้ operator copy ไปเป็นไฟล์ใหม่ก่อนแก้. ตัว CLI ไม่มี editor และไม่มี agent ที่ submit ให้อัตโนมัติ. ผู้สร้าง submission คือ operator หรือ external tooling ที่ผู้ใช้ควบคุม

ตัวอย่างรูปแบบการ confirm:

```yaml
cves:
  CVE-YYYY-NNNN:
    module:
      suggested: exploit/...
      confirmed: exploit/...
    target:
      index:
        suggested: 0
        confirmed: 0
      name:
        suggested: Automatic
        confirmed: Automatic
    targeturi:
      suggested: /
      confirmed: /
    payload:
      suggested: cmd/unix/reverse
      confirmed: cmd/unix/reverse
    execution_protocol:
      mode: check-then-exploit
      confirmed: true
```

หรือ skip:

```yaml
decision:
  confirmed: skip
  reason: "out of authorized test scope"
```

คำสั่ง submission:

```bash
viper submit-attack-form RUN_ID EDITED_ATTACK_FORM.yaml
```

CLI ส่ง path เข้า `ProductionRuntime.submit_attack_form()`. Runtime สร้าง Resolver backend เพื่อให้ payload introspector โหลด schema ของ payload ที่มนุษย์เลือกจาก `msf-resolver-host`, แล้วเรียก `AttackFormOrchestrator.apply_attack_form()`

Source: `src/kalama/cli.py:181-184`, `src/kalama/runtime.py:160-170`

## 7. Attack Form submission ถูก merge อย่างไร

```mermaid
sequenceDiagram
    participant H as Operator
    participant CLI as CLI/Runtime
    participant O as AttackFormOrchestrator
    participant B as Canonical base config
    participant V as Config validator
    participant S as State/Artifacts

    H->>CLI: submit-attack-form RUN_ID file.yaml
    CLI->>O: apply_attack_form(path)
    O->>O: hash raw submission; detect duplicate
    O->>S: assert WAITING_FOR_USER_INPUT / ATTACK_FORM
    O->>S: verify RESOLVER_BEFORE + generated ATTACK_FORM
    O->>B: load latest EXPLOIT_CONFIG_BEFORE or Resolver base
    O->>O: parse YAML + verify schema/run/phase/revision/base SHA
    O->>O: reject unknown/non-editable CVEs
    loop each canonical CVE entry
      O->>O: compare read-only rank/guidance/candidates
      O->>B: apply explicit confirmed values only
      O->>V: validate_exploit_config(updated config)
      V-->>O: ready or unresolved + issues
    end
    O->>S: write submission snapshot
    O->>S: write EXPLOIT_CONFIG_BEFORE revision + lineage
    alt unresolved entries remain
      O->>S: generate Attack Form revision N+1
      O-->>H: WAITING_FOR_USER_INPUT
    else all ready/skipped
      O-->>H: PAUSED for Before Exploit
    end
```

### 7.1 Base ที่ใช้ merge

- submission ครั้งแรกใช้ CVE configs ใน `RESOLVER_BEFORE`
- revision ถัดไปใช้ latest `EXPLOIT_CONFIG_BEFORE` เป็น base
- submission ต้อง echo `base_resolver_sha256`
- ถ้ามี prior config ต้อง echo `base_config_sha256`
- revision/SHA ไม่ตรง canonical current state → `ATTACK_FORM_STALE`

### 7.2 Apply เฉพาะ `confirmed`

Helper `_confirmed()` ถือว่ามี human input เฉพาะ mapping ที่มี key `confirmed` และ value ไม่เป็น `null`. การแก้ `suggested` อย่างเดียวไม่ทำให้ค่าถูกใช้

เมื่อ apply ค่า human ระบบสร้าง `ExploitValue` ใหม่ด้วย:

```text
source = HUMAN_ATTACK_FORM
confirmation_status = HUMAN_CONFIRMED
value = submitted confirmed value
```

### 7.3 Read-only/tamper checks และค่าที่ไม่ถูก trust

- `rank` ต้องเหมือน generated form
- `guidance` ต้องเหมือน generated form
- `module.candidates` ถ้าส่งกลับมาต้องเหมือน generated form
- CVE ต้องอยู่ canonical config และต้องเป็น CVE ที่ form เปิดให้แก้
- `RHOSTS` เปลี่ยนไม่ได้; ถ้าส่ง confirmed ต้องเท่ากับ canonical value
- module/target/payload/options ต้องอยู่ใน discovered schemas/allowlists

Attack applier ไม่ได้ใช้ projection ในไฟล์ที่แก้เป็น base ใหม่: มัน reconstruct config จาก canonical Resolver/config artifact แล้วอ่านเฉพาะ explicit `confirmed` fields. ดังนั้น display field บางตัวที่ไม่มี equality check เช่น `input_reasons` หรือข้อความ suggestion ที่ถูกแก้ จะไม่กลายเป็น canonical value; authority ยังอยู่ที่ canonical base และ allowlisted confirmation logic

### 7.4 Payload เป็นกรณีพิเศษ

Form รอบแรกมี compatible payload names แต่ option schema อาจยังไม่ materialize. เมื่อ operator confirm payload:

1. ตรวจว่าชื่ออยู่ใน `compatible_payloads`
2. Runtime introspect payload schema แบบ live
3. ตรวจว่า introspected payload identity ตรงชื่อที่เลือก
4. สร้าง payload options พร้อม default/suggested source
5. apply `payload_options.*.confirmed`
6. validator ตรวจ required options อีกครั้ง

นี่คือเหตุผลที่บางครั้ง confirm payload รอบแรกแล้วยังได้ form revision ถัดไปเพื่อกรอก payload options

Source: `src/kalama/resolution/confirmation_orchestrator.py:123-272`, `src/kalama/resolution/submission.py:35-43`, `src/kalama/resolution/submission.py:102-139`, `src/kalama/resolution/submission.py:142-327`

## 8. Attack Form revision loop

```mermaid
stateDiagram-v2
    [*] --> FormR1: Resolver needs human input
    FormR1 --> SubmitR1: operator submits
    SubmitR1 --> ConfigR1: apply + validate + snapshot
    ConfigR1 --> Ready: all entries ready/skipped
    ConfigR1 --> FormR2: unresolved entries only
    FormR2 --> SubmitR2: operator submits
    SubmitR2 --> ConfigR2: apply over ConfigR1
    ConfigR2 --> Ready: all entries ready/skipped
    ConfigR2 --> FormR3: still unresolved
    Ready --> BeforeExploit
```

Form revision ถัดไปมีเฉพาะ entries ที่ยัง `WAITING_FOR_USER_INPUT`; confirmed/skipped entry ไม่ถูกถามซ้ำ. Canonical config artifact ยังคงเก็บ entries ทั้งหมด

Current behavior ที่ควรรู้: form `r1` overlay guidance จาก `guidance_by_cve`; revision ถัดไปเรียก `attack_form()` จาก updated config โดยไม่ได้ส่ง guidance map ซ้ำ. Guidance artifact ยังอยู่เป็น audit evidence แต่ guidance block/display overlay ไม่ถูก re-attach โดย builder รอบถัดไป

Source: `src/kalama/resolution/confirmation_orchestrator.py:274-353`

---

## 9. Patch Form: แหล่งข้อมูลต้นทาง

Patch Form เป็น projection จาก `PatchPlan.actions[]` เฉพาะ action ที่ `WAITING_FOR_USER_INPUT`

```mermaid
flowchart TD
    AB["ATTACK_BEFORE\nconfirmed-impact CVEs"] --> PLAN["build_patch_plan"]
    T30["TOP30_BEFORE\npackage occurrences"] --> PLAN
    TF["target facts"] --> DISC["remediation discovery"]
    T30 --> DISC
    DISC --> C["RemediationCandidate"]
    K["Compatible remediation knowledge"] --> C
    C --> PLAN
    PLAN --> A["PatchAction[]"]
    A --> V["planning reasons/readiness"]
    V --> FORM["Patch Form builder"]
    FORM --> YAML["patch_form_RUN_ID_rN.yaml"]
```

ข้อมูลสามระดับ:

1. **Evidence identity** — target CVEs, package/ecosystem, before versions, scanner fixed versions
2. **Candidate suggestion** — fix type, target version, artifact source/checksum, strategy
3. **Human-only execution choice** — confirmed source/version/strategy/command/validation/disposition

Source: `src/kalama/remediation/orchestrator.py:146-214`, `src/kalama/remediation/planner.py:34-117`

## 10. Patch Form ถูกสร้างอย่างไร

```mermaid
sequenceDiagram
    participant O as PatchPlanningOrchestrator
    participant P as PatchPlan
    participant B as form builder
    participant W as immutable writer
    participant S as RunState

    O->>P: build plan from verified artifacts
    O->>O: publish PATCH_PLAN + optional REMEDIATION_DISCOVERY
    alt plan is WAITING_FOR_USER_INPUT
      O->>B: _form(plan, run_id, plan_sha)
      loop waiting actions only
        B->>B: copy evidence identity
        B->>B: project candidate values into suggested
        B->>B: initialize confirmed fields as null
      end
      B-->>O: Patch Form object
      O->>W: immutable YAML write
      W-->>O: form SHA-256
      O->>O: load YAML back and compare object/hash
      O->>S: record PATCH_FORM reference
      O->>S: WAITING_FOR_USER_INPUT / PATCH_FORM
    else plan ready
      O->>S: PAUSED / PATCH_EXECUTION
    end
```

Production runtime ปัจจุบันไม่ได้ wire Patch LLM guidance service. ดังนั้น form จริงจาก CLI ถูกเติมโดย deterministic discovery + compatible knowledge + builder; ไม่ได้มี LLM มาเขียน Patch Form

Source: `src/kalama/remediation/orchestrator.py:113-144`, `src/kalama/remediation/orchestrator.py:203-281`, `src/kalama/runtime.py:322-337`

## 11. Patch Form: provenance ราย field

| Form field | แหล่งข้อมูล | ใครเติม suggestion | ใครเติม confirmed/effective value |
|---|---|---|---|
| `target_cves` | `ATTACK_BEFORE` confirmed-impact set + package grouping | system | read-only |
| `package.name/ecosystem` | `TOP30_BEFORE.occurrences` | system | read-only |
| `package.before_versions` | occurrence `installed_version` | system | read-only |
| `package.scanner_fixed_versions` | occurrence `fixed_versions[]` | system | read-only evidence |
| `input_reasons` | planner/readiness validator | system | read-only; recompute หลัง submission |
| `fix_type.suggested` | remediation candidate หรือ occurrence classification | discovery/knowledge | operator `confirmed` |
| `target_version.scanner_candidates` | scanner fixed versions | system | read-only display ใน r1 |
| `target_version.suggested` | remediation candidate | discovery/knowledge | operator `confirmed` |
| `artifact.suggested_source` | candidate `source_url` | discovery/knowledge | operator `confirmed_source` |
| `artifact.checksum.suggested` | candidate checksum | discovery/knowledge | operator checksum `confirmed` |
| artifact identifier/build/image fields | candidate/source-build/image discovery | system ใน revision builder ที่รองรับ | operator supplies/accepts explicit values |
| `strategy.suggested` | candidate strategy | discovery/knowledge | operator `confirmed` |
| `command.confirmed` | ไม่มี automatic execution command ที่ trusted | ไม่มี | operator |
| `validation_command.confirmed` | ไม่มี automatic confirmation | ไม่มี | operator |
| `execution_target` | literal `patch-workspace` | system | operatorเปลี่ยนเป็นค่าอื่นไม่ได้ |
| `major_version_approved` | planner reason | system initializes null | operator set true |
| `disposition` | action default `EXECUTE` | system | operatorอาจเลือก `SKIP_OUT_OF_SCOPE` |
| `disposition_reason` | existing action/retry context | system | operator; required เมื่อ skip |
| `notes` | empty display field | ไม่มี | ไม่มีผลต่อ execution contract ใน applier ปัจจุบัน |

Candidate จาก automatic discovery เริ่ม `trusted=False`; การมี `suggested_source` หรือ `suggested target_version` จึงยังอาจมี `ARTIFACT_SOURCE_UNRESOLVED`. เมื่อ operator confirm target/source ระบบ tag candidate เป็น trusted และตั้ง `source_authority=human_patch_form` ตาม field ที่ใช้

Source: `src/kalama/remediation/orchestrator.py:113-144`, `src/kalama/remediation/confirmation_orchestrator.py:50-62`, `src/kalama/remediation/confirmation.py:56-138`

## 12. ใครแก้ Patch Form

เช่นเดียวกับ Attack Form ผู้แก้คือ operator/external tooling ที่ผู้ใช้ควบคุม ไม่ใช่ executor

```yaml
actions:
  patch-001:
    target_cves: [CVE-YYYY-NNNN]
    package:
      name: example-package
      ecosystem: debian
      before_versions: ["1.0"]
      scanner_fixed_versions: ["1.1"]
    fix_type:
      suggested: C
      confirmed: C
    target_version:
      suggested: "1.1"
      confirmed: "1.1"
    artifact:
      suggested_source: null
      confirmed_source: "trusted-source-or-identifier"
      checksum:
        suggested: null
        confirmed: "sha256:..."
    strategy:
      suggested: PACKAGE_MANAGER
      confirmed: PACKAGE_MANAGER
    command:
      confirmed: "..."
    validation_command:
      confirmed: "..."
    execution_target: patch-workspace
```

หรือ action นอก scope:

```yaml
disposition:
  suggested: EXECUTE
  confirmed: SKIP_OUT_OF_SCOPE
disposition_reason: "not part of the authorized remediation scope"
```

```bash
viper submit-patch-form RUN_ID EDITED_PATCH_FORM.yaml
```

Source: `src/kalama/cli.py:181-184`, `src/kalama/runtime.py:169-171`

## 13. Patch Form submission ถูก merge อย่างไร

```mermaid
sequenceDiagram
    participant H as Operator
    participant CLI as CLI/Runtime
    participant O as PatchConfirmationOrchestrator
    participant P as Canonical PatchPlan
    participant V as Plan validator
    participant S as State/Artifacts

    H->>CLI: submit-patch-form RUN_ID file.yaml
    CLI->>O: apply_patch_form(path)
    O->>O: hash submission; detect duplicate
    O->>S: assert waiting PATCH_FORM state
    O->>S: load/verify current PATCH_PLAN + PATCH_FORM
    O->>O: parse YAML + verify schema/run/phase/revision/base SHA
    O->>P: reconstruct typed PatchPlan
    O->>O: reject unknown/tampered evidence
    O->>P: apply explicit confirmed fields
    O->>V: validate_patch_plan(updated)
    V-->>O: action status + plan readiness
    O->>S: immutable submission snapshot
    O->>S: write PATCH_PLAN revision + provenance
    alt still waiting
      O->>S: generate Patch Form revision N+1
      O-->>H: WAITING_FOR_USER_INPUT
    else ready/skipped
      O-->>H: PAUSED / STEP_5_PATCH_EXECUTION
    end
```

### 13.1 Tamper checks

ค่าต่อไปนี้เป็น evidence projection และเปลี่ยนไม่ได้:

- `target_cves`
- package name/ecosystem/before versions/scanner fixed versions
- current `input_reasons`
- `fix_type.suggested`
- `strategy.suggested`
- `target_version.suggested`
- artifact `suggested_source`
- checksum `suggested`

### 13.2 Apply rules

- `fix_type.confirmed` ต้อง map เป็น `FixType`
- `strategy.confirmed` ต้อง map เป็น `PatchStrategy`
- `target_version.confirmed` ต้องเป็น non-empty string; candidate กลายเป็น trusted
- `confirmed_source` ต้องเป็น non-empty string; set source URL/identifier/type/authority
- source identifier/build system/image reference/image ID ถ้ามีต้องเป็น non-empty string
- checksum `confirmed` ต้องเป็น non-empty string
- command ต้อง non-empty
- execution target ต้องเท่ากับ `patch-workspace`
- `major_version_approved: true` ถูกบันทึกใน `human_confirmed_fields`
- skip ต้องมี non-empty disposition reason

หลัง apply ระบบไม่เชื่อ form status เดิม แต่เรียก `validate_patch_plan()` เพื่อคำนวณ reasons/status/readiness ใหม่จาก canonical values

Source: `src/kalama/remediation/confirmation.py:17-139`, `src/kalama/remediation/codec.py:44-95`

## 14. Readiness หลังผู้ใช้เติม Patch Form

```mermaid
flowchart TD
    SUB["Confirmed Patch Form values"] --> C["Updated PatchAction"]
    C --> V["validate_patch_action"]
    V --> Q1{"disposition=SKIP?"}
    Q1 -- yes --> SR["reason required\nstatus=SKIP_OUT_OF_SCOPE"]
    Q1 -- no --> Q2{"fix type + strategy + target version\ntrusted source/authority complete?"}
    Q2 -- no --> W["WAITING_FOR_USER_INPUT"]
    Q2 -- yes --> Q3{"strategy-specific requirements complete?"}
    Q3 -- no --> W
    Q3 -- yes --> R["READY_FOR_PATCH_EXECUTION"]
    R --> P{"all actions ready or skipped?"}
    SR --> P
    P -- yes --> READY["Plan READY_FOR_PATCH_EXECUTION"]
    P -- no --> WAIT["Plan WAITING_FOR_USER_INPUT"]
```

Strategy-specific checks เช่น:

- `HUMAN_COMMAND` ต้องมี command และ execution target=`patch-workspace`
- `PREBUILT_IMAGE_REPLACEMENT` ต้องมี source identifier
- `IMAGE_REPLACEMENT` ต้องมี replacement target + checksum
- source-build/image path บางแบบต้องมี source identifier + build system
- `REBUILD` ต้องมี source/build/replacement/checksum/command ครบ
- major-version reason ต้องมี human approval

Source: `src/kalama/remediation/codec.py:44-95`

## 15. Patch Form revision shape ใน source ปัจจุบัน

มี builder สองจุด:

1. `PatchPlanningOrchestrator._form()` สร้าง `r1`
2. `PatchConfirmationOrchestrator._form()` สร้าง revision ถัดไป

สอง builder มี shape บางส่วนไม่เท่ากันใน source ปัจจุบัน:

| Field | r1 builder | revision ถัดไป |
|---|---|---|
| `target_version.scanner_candidates` | มี | ไม่ re-emit |
| `disposition` / `disposition_reason` | ไม่ emit | emit |
| artifact `source_identifier` | ไม่ emit | emit |
| artifact `build_system` | ไม่ emit | emit |
| artifact `image_reference` / `image_id` | ไม่ emit | emit |

นี่คือ current implementation behavior. Applier รองรับ fields เหล่านี้ตาม allowlist แม้ shape ที่ generator แสดงในแต่ละ revision จะต่างกัน. ไม่ควรสมมติว่า r1 และ rN เป็น template เดียวกันทุก key

Source: `src/kalama/remediation/orchestrator.py:113-144`, `src/kalama/remediation/confirmation_orchestrator.py:50-62`

## 16. Form revision และ canonical artifacts

```mermaid
flowchart TD
    G["Generated canonical form rN"] --> E["Operator edited copy"]
    E --> S["Submission snapshot rN"]
    S --> C["Canonical config/plan revision rN"]
    C --> V{"ready?"}
    V -- no --> N["Generated canonical form rN+1\nwaiting entries/actions only"]
    N --> E2["Operator edited copy"]
    E2 --> S2["Submission snapshot rN+1"]
    S2 --> C2["Canonical config/plan revision rN+1"]
    V -- yes --> X["Executor boundary"]
    C2 --> X
```

Attack lineage:

```text
ATTACK_FORM → ATTACK_FORM_SUBMISSION → EXPLOIT_CONFIG_BEFORE
resolver_sha256 + form_sha256 + submission_sha256 + previous_config_sha256
```

Patch lineage:

```text
PATCH_FORM → PATCH_FORM_SUBMISSION → PATCH_PLAN revision
previous_patch_plan_sha256 + patch_form_sha256 + submission_sha256
```

Executor ไม่อ่าน edited copy โดยตรง. มันอ่าน canonical config/plan artifact ที่ orchestrator สร้างหลัง validation

รายละเอียดการเขียนไฟล์ปัจจุบัน: Attack submission ใช้ atomic write ที่ path ตาม revision ส่วน Patch submission ใช้ immutable write/link. ทั้งคู่ถูกอ้างด้วย SHA-256 ใน state/lineage แต่ semantics บน filesystem ไม่เหมือนกัน

## 17. คำตอบแบบสั้นที่สุด

```mermaid
flowchart LR
    E["Evidence"] --> B["System form builder"]
    B --> S["Suggested/default/read-only fields"]
    S --> H["Human fills confirmed fields"]
    H --> O["Confirmation orchestrator"]
    O --> V["Deterministic validation"]
    V --> C["Canonical config/plan"]
    C --> X["Execution"]
```

- ระบบเติม “สิ่งที่รู้และสิ่งที่แนะนำ”
- Knowledge/LLM ช่วย suggestion ได้ แต่ไม่ confirm
- มนุษย์เติม “การยืนยัน/การตัดสินใจ”
- Orchestrator ตรวจและแปลง submission เป็น canonical artifact
- Executor ใช้ canonical artifact ไม่ใช้ form โดยตรง

## 18. Source map

| เรื่อง | Source |
|---|---|
| Attack Form projection | `src/kalama/resolution/artifacts.py:57-181` |
| Attack Form creation | `src/kalama/resolution/orchestrator.py:282-329` |
| Attack confirmation rules | `src/kalama/resolution/submission.py:29-327` |
| Attack revision/lineage | `src/kalama/resolution/confirmation_orchestrator.py:82-353` |
| Patch Form r1 projection | `src/kalama/remediation/orchestrator.py:113-144` |
| Patch Form rN projection | `src/kalama/remediation/confirmation_orchestrator.py:43-113` |
| Patch confirmation rules | `src/kalama/remediation/confirmation.py:17-139` |
| Patch readiness recomputation | `src/kalama/remediation/codec.py:44-95` |
| CLI/runtime submit path | `src/kalama/cli.py:181-184`, `src/kalama/runtime.py:160-171` |
