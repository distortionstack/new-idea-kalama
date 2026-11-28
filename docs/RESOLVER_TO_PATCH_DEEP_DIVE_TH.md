# VIPER / Kalama Deep Dive: Resolver → Patch

เอกสารนี้เจาะ flow ตั้งแต่ `STEP_4_RESOLVER` จนจบ `STEP_5_PATCH_EXECUTION` โดยอิง source ปัจจุบันของ repository ไม่ใช่ภาพ architecture ในอุดมคติ ระบบแยกข้อมูลที่ค้นพบ, ค่าที่แนะนำ, ค่าที่มนุษย์ยืนยัน, หลักฐานจากการ execute และผลตัดสินจาก oracle ออกจากกันตลอดสาย

รายละเอียดเฉพาะว่าข้อมูลใน Attack/Patch Form มาจากไหนและใครเติมแต่ละช่อง ดู [FORM_PROVENANCE_DEEP_DIVE_TH.md](FORM_PROVENANCE_DEEP_DIVE_TH.md)

## 1. Data lineage ทั้งช่วง

```mermaid
flowchart LR
    subgraph Existing["Canonical evidence จาก Step 2/3"]
      RS["RunState\ntarget identity + runtime facts"]
      T30["TOP30_BEFORE\nranked CVEs + occurrences"]
      TB["TRIVY_BEFORE\nscanner raw report"]
    end

    subgraph Resolver["STEP_4_RESOLVER"]
      MSF["Metasploit metadata\ncache / live msfconsole / approved fixtures"]
      R["Discovery + ranking + ExploitConfig"]
      K["Compatible validated knowledge"]
      E["EvidencePack"]
      L["Optional LLM suggestion"]
      AF["Attack Form"]
      EC["EXPLOIT_CONFIG_BEFORE"]
    end

    subgraph Before["STEP_4_BEFORE_EXPLOIT"]
      ENV["Environment validation"]
      ATT["Approved attempt"]
      ORA["Conservative oracle"]
      AB["ATTACK_BEFORE"]
    end

    subgraph Plan["STEP_5_PATCH_PLAN"]
      SEL["confirmed-impact CVEs only"]
      GRP["group by package key"]
      DISC["Remediation discovery"]
      PP["PATCH_PLAN / Patch Form"]
    end

    subgraph Exec["STEP_5_PATCH_EXECUTION"]
      WS["workspace / prebuilt image"]
      IMG["patched image"]
      AFTER["victim-after-RUN_ID"]
      PR["PATCH_RESULT"]
    end

    RS --> R
    T30 --> R
    MSF --> R
    R --> K
    R --> E
    K --> E
    E --> L
    R --> AF
    K --> AF
    L --> AF
    AF -->|"human submit + validation"| EC
    EC --> ENV
    RS --> ENV
    ENV --> ATT
    ATT --> ORA
    ORA --> AB
    AB --> SEL
    T30 --> GRP
    SEL --> GRP
    GRP --> DISC
    DISC --> PP
    TB --> PP
    PP --> WS
    WS --> IMG
    IMG --> AFTER
    AFTER --> PR
```

กติกาหลัก:

- ทุก input artifact ถูกอ่านผ่าน reference ใน `RunState`: path, schema, SHA-256 และ run/phase identity ต้องตรง
- suggestion ไม่กลายเป็น confirmation อัตโนมัติ
- LLM ไม่ใช่แหล่ง truth; deterministic facts และ compatible validated knowledge มี precedence สูงกว่า
- exploit outcome ไม่ได้มาจากข้อความว่า Metasploit ทำงานจบ; oracle ต้องเห็น evidence ที่ผูกกับ target
- Patch Planning รับเฉพาะ `EXPLOIT_SUCCEEDED` หรือ `USER_CONFIRMED_IMPACT`
- Patch Execution ยังไม่ถือว่า remediation verified; `PATCH_RESULT.remediation_verified` เริ่มเป็น `false`

Source: `src/kalama/resolution/orchestrator.py:113-187`, `src/kalama/execution/orchestrator.py:91-229`, `src/kalama/remediation/orchestrator.py:89-214`, `src/kalama/remediation/execution_orchestrator.py:78-174`

---

## 2. Resolver boundary และ input contract

Resolver เริ่มได้เมื่อ run เป็น `PAUSED`, `current_stage == STEP_4_RESOLVER`, Step 2/3 สำเร็จ, Resolver ยัง `NOT_STARTED`, มี target facts และไม่มี run อื่นกำลัง `RUNNING`.

```mermaid
flowchart TD
    S["RunState"] --> G{"Resolver boundary valid?"}
    G -- no --> X["INVALID_RUN_STATE / ACTIVE_RUN_CONFLICT"]
    G -- yes --> R["load TOP30_BEFORE reference"]
    R --> H{"file + SHA-256 + schema valid?"}
    H -- no --> E["FAILED_FATAL\nARTIFACT_INTEGRITY_ERROR"]
    H -- yes --> I{"run_id ตรง และ phase=before?"}
    I -- no --> E
    I -- yes --> P["parse ranked_cves"]
    P --> V{"rank ต่อเนื่อง, CVE unique,\noccurrences เป็น object array?"}
    V -- no --> E
    V -- yes --> OK["เริ่ม per-CVE Resolver"]
```

`TOP30_BEFORE.ranked_cves[]` ถูกแปลงเป็น `RankedCVEInput(rank, cve_id, occurrences)`. Occurrence เป็น lineage ที่มาจาก scanner/prioritizer เช่น `package_purl`, `package_name`, `installed_version`, `fixed_versions`, `result_type` และ `result_class`. Resolver ไม่ย้อนอ่าน Trivy raw report ในขั้นนี้

Target facts จาก state ถูก normalize เป็น `TargetFacts`:

| กลุ่มข้อมูล | ใช้ทำอะไร |
|---|---|
| container/image ID, digest, platform | bind config และตรวจ target identity/platform |
| Docker network + target IP | สร้าง `RHOSTS`; resolve MSF IP สำหรับ `LHOST` |
| listening/observed ports | strong evidence สำหรับ `RPORT` และ ranking |
| reachable ports | strong evidence สำหรับ `RPORT` และ ranking |
| exposed/published ports | evidence ประกอบ แต่ไม่พอพิสูจน์ว่า service ฟังอยู่ |

ถ้า resolve IP ของ `msf-resolver-host` ไม่ได้ ระบบเก็บ `msf_ip=None`; ไม่เดา `LHOST`

Source: `src/kalama/resolution/orchestrator.py:113-177`, `src/kalama/resolution/resolver_stage.py:18-72`

## 3. Metasploit discovery: candidate มาจากไหน

ต่อหนึ่ง CVE ระบบเรียก `discover_cve()` โดย candidate มาจากสามทาง:

1. Metadata cache — ใช้เมื่อ cache มีรายการของ CVE
2. Live `msfconsole search` — fallback เมื่อ cache โหลดไม่ได้ (`cache is None`)
3. Approved lab fixtures — merge เพิ่มโดยมี collision guard; ชื่อ fixture ที่ชน stock discovery แบบไม่ปลอดภัยถูกปฏิเสธ

จากนั้นระบบ query live metadata จาก `msf-resolver-host`: module path/source, rank, `check()` support, options/defaults, targets/default target, platform/architecture และ compatible payload allowlist

```mermaid
sequenceDiagram
    participant R as Resolver
    participant C as Metadata cache
    participant M as msf-resolver-host
    participant F as Approved fixtures

    R->>C: find candidates by CVE
    R->>F: find fixture candidates
    alt cache has candidates
      C-->>R: fullnames + cached metadata
    else cache unavailable
      R->>M: search cve:CVE-ID
      M-->>R: live fullnames
    else cache available but empty
      C-->>R: empty stock set
    end
    R->>R: reject unsafe fullname collision
    R->>M: introspect every module
    M-->>R: options, rank, check, targets, platform
    R->>M: query compatible payloads
    M-->>R: payload allowlist/status
    R->>R: create DiscoveryResult
```

ไม่มี module → `NO_MSF_MODULE`; backend/query error → `ENVIRONMENT_ERROR`. Error ไม่ถูกแปลงเป็นข้อสรุปว่า target ปลอดภัย

Source: `src/kalama/resolver/core.py:55-195`, `src/kalama/resolver/backend.py:363-410`, `src/kalama/resolver/backend.py:703-746`

## 4. Candidate ranking เป็นเพียง ordering

คะแนนมาจาก:

| Evidence | คะแนน |
|---|---:|
| Metasploit rank | `manual=0` ถึง `excellent=6` |
| รองรับ `check()` | +2 |
| default `RPORT` ตรง observed/reachable target port | +2 |
| มี live introspection | +1 |

Match เฉพาะ `EXPOSE`/published metadata โดยไม่มี runtime evidence ไม่ได้ strong port score. Module path ใช้เป็น stable tie-break เท่านั้น

```mermaid
flowchart LR
    C["Candidates"] --> S["score evidence"]
    S --> O["sort score desc"]
    O --> D{"count / top gap"}
    D -->|0| N["NO_CANDIDATES"]
    D -->|1| ONE["SINGLE_CANDIDATE"]
    D -->|"gap >= 2 และไม่ใช่คนละ plausible service"| W["CLEAR_WINNER"]
    D -->|อื่น ๆ| A["AMBIGUOUS"]
```

`CLEAR_WINNER` ยังต้อง human confirm. เฉพาะ `SINGLE_CANDIDATE` ที่ module selection auto-confirm เพราะไม่มี ambiguity ในการเลือก module; ไม่ได้หมายความว่า exploit ใช้ได้หรือ target vulnerable

Source: `src/kalama/resolver/core.py:28-52`, `src/kalama/resolver/core.py:263-402`, `src/kalama/resolver/config.py:76-112`

## 5. `ExploitConfig` ถูกประกอบทีละ field อย่างไร

```mermaid
flowchart LR
    CVE["RankedCVEInput"] --> D["discover_cve"]
    TF["TargetFacts"] --> R["rank candidates"]
    D --> R
    R --> B["build_exploit_config"]
    TF --> B
    B --> V["validate_exploit_config"]
    V --> READY["READY_TO_EXECUTE / READY_FOR_CONFIRMATION / UNRESOLVED"]
```

Config แยกเป็น:

- invariant: module, target profile, `TARGETURI`, module options, payload/options, preconditions, pre-attack และ execution protocol
- environment binding: run/phase/container/image/network/IP และ `RHOSTS/RPORT/LHOST`

| Field | Source เริ่มต้น | Confirmation |
|---|---|---|
| module | discovery + ranking | single candidate auto-confirm; อื่น ๆ suggestion |
| target index/name | live MSF targets/default | suggestion ต้อง human confirm |
| `TARGETURI` | module default หรือ deterministic hint | required แล้วต้อง confirm |
| module options | live option schema/default | required field ต้อง confirm |
| payload | compatible payload allowlist | เลือกได้เฉพาะ allowlist |
| payload options | live introspection หลังเลือก payload | required field ต้อง confirm |
| `RHOSTS` | canonical target IP | auto-confirm จาก target fact |
| `RPORT` | module default + runtime service ports | auto-confirm เฉพาะกรณี sole port ตรง default |
| `LHOST` | MSF IP บน target network | suggestion |
| execution protocol | module capability | ต้อง human confirm |

```mermaid
flowchart TD
    P["observed + reachable ports"] --> C{"จำนวน ports"}
    C -->|">1"| M{"default อยู่ใน set?"}
    M -->|yes| MS["suggest default"]
    M -->|no| MU["unresolved"]
    C -->|"=1"| D{"module default"}
    D -->|"ตรง sole port"| AC["AUTO_CONFIRMED"]
    D -->|"ไม่มี"| SS["suggest sole port"]
    D -->|"ไม่ตรง"| DS["suggest module default\nuncorroborated"]
    C -->|"=0"| MD{"มี default?"}
    MD -->|yes| DEF["suggest default"]
    MD -->|no| U["unresolved"]
```

`validate_exploit_config()` เป็น authority ตรวจ module/target/`TARGETURI`/required options/environment/protocol/platform/local-exploit context/payload/preconditions. มันสร้าง structured issues โดยไม่เรียก external service

Source: `src/kalama/resolution/resolver_stage.py:75-108`, `src/kalama/resolver/config.py:76-306`, `src/kalama/resolver/config.py:309-498`

## 6. Knowledge และ LLM Assist: merge order และ evidence gate

Resolver lookup knowledge ด้วย `cve_id`, component (`package_purl` ก่อน fallback เป็น `package_name`) และ context ของ ecosystem/version/image family. เฉพาะ compatible validated record ชนิด `attack_config` เท่านั้นที่นำมาใช้ และ knowledge เติมได้เฉพาะ `targeturi`, `rport`, `payload`

LLM attack path มี field whitelist **exactly**:

```text
target
targeturi
rport
payload
```

Module, `RHOSTS`, `LHOST`, command, execution protocol และ arbitrary options ไม่ถูก schedule ให้ LLM ใน production field-level path

```mermaid
flowchart TD
    D["Deterministic confirmed facts"] --> P["highest precedence"]
    K["Compatible VALIDATED knowledge"] --> Q["fill unresolved only"]
    P --> U["compute unresolved eligible fields"]
    Q --> U
    U -->|none| STOP["no provider call"]
    U -->|ยังขาด| CC["CandidateContext"]
    CC --> FR["FieldRequest"]
    FR --> COL["EvidenceCollector"]
    COL --> USE{"useful evidence?"}
    USE -- no --> MAN["manual Attack Form"]
    USE -- yes --> EP["exact EvidencePack"]
    EP --> LLM["LLM provider"]
    LLM --> DV["deterministic validator"]
    DV --> S["accepted suggestion only"]
    S --> AF["Attack Form\nconfirmed remains null"]
```

Evidence collector ประกอบข้อมูลจาก runtime facts, MSF metadata/references, knowledge, CISA KEV และ NVD/vendor sources ตาม policy. ถ้าไม่มี stable component identity/useful evidence หรือ collector/provider error ระบบไม่ fail Resolver แต่กลับ manual form

Proposal validator bind กับ `run_id`, `cve_id`, EvidencePack SHA-256, candidate digest, field-evidence digest และ evidence references จริงใน pack. Value ต้องอยู่ใน supported set เช่น payload ต้องอยู่ใน compatible allowlist, target ต้องตรง live target index/name และ `rport` ต้องมี evidence support

สามสถานะต้องไม่ปนกัน:

| Layer | ความหมาย |
|---|---|
| provider | request/response/model/parse/latency |
| evidence gate | มี usable evidence ถึงขั้นเรียก provider หรือไม่ |
| validator | proposal bind กับ evidence และค่าผ่าน allowlist หรือไม่ |

HTTP success ไม่เท่ากับ inference usable; ต้อง parse output และ validator ต้องให้ decision ก่อนจึงมี suggestion

Source: `src/kalama/resolution/orchestrator.py:68-90`, `src/kalama/resolution/orchestrator.py:189-229`, `src/kalama/resolution/llm_fields.py:1-45`, `src/kalama/resolution/llm_fields.py:67-143`, `src/kalama/resolution/llm_fields.py:360-485`, `src/kalama/guidance/validator.py:15-106`

## 7. Resolver artifacts และ Attack Form

หลังวิเคราะห์ ระบบตรวจว่า count/order ของ Resolver result ตรง `TOP30_BEFORE` แบบ exact ก่อน publish

| Artifact | เนื้อหา | บทบาท |
|---|---|---|
| `RESOLVER_BEFORE` | discovery, ranking, config, validation ต่อ CVE | canonical analysis |
| `KNOWLEDGE_HITS` | compatible knowledge records | provenance |
| `LLM_GUIDANCE` | provider/model/outcomes/diagnostics | suggestion audit trail |
| `ATTACK_FORM` | editable projection ของ CVE ที่รอ input | human review surface |

Form มีเฉพาะ `WAITING_FOR_USER_INPUT`/`UNRESOLVED_CONFIG` ที่มี config/validation และ module เป็น `exploit/` หรือ `auxiliary/`. มัน bind กับ `base_resolver_sha256`

```yaml
schema: kalama.attack-form/v1
run_id: RUN_ID
phase: before
revision: 1
base_resolver_sha256: ...
cves:
  CVE-...:
    module:
      suggested: ...
      confirmed: null
      candidates: [...]
    target:
      index: {suggested: ..., confirmed: null}
      name: {suggested: ..., confirmed: null}
    targeturi: {suggested: ..., confirmed: null}
    payload:
      suggested: ...
      confirmed: null
      compatible: [...]
    environment:
      rhosts: ...
      rport: {suggested: ..., confirmed: null}
      lhost: ...
    execution_protocol:
      mode: ...
      confirmed: null
    decision:
      confirmed: null
      reason: null
```

Source: `src/kalama/resolution/orchestrator.py:183-319`, `src/kalama/resolution/artifacts.py:80-181`

## 8. Attack Form submission → canonical config

```mermaid
sequenceDiagram
    participant H as Human
    participant O as AttackFormOrchestrator
    participant S as State/Artifacts
    participant V as Config validator

    H->>O: submit edited Attack Form
    O->>S: load current form + Resolver/config base
    O->>O: verify schema/run/phase/revision/base SHA
    O->>O: reject immutable/unknown field tampering
    loop each editable CVE
      O->>O: apply explicit confirmed values
      O->>O: check candidate/target/payload/option schemas
      O->>V: validate updated ExploitConfig
      V-->>O: readiness + issues
    end
    O->>S: immutable submission snapshot
    O->>S: publish EXPLOIT_CONFIG_BEFORE revision
    alt still unresolved
      O->>S: publish next Attack Form revision
      O-->>H: WAITING_FOR_USER_INPUT
    else ready or explicitly skipped
      O-->>H: PAUSED / BEFORE_EXPLOIT_NOT_INTEGRATED
    end
```

กติกา apply สำคัญ:

- module ต้องเป็น discovered candidate
- target index/name ต้องอยู่ใน target list และสัมพันธ์กัน
- payload ต้องอยู่ใน compatible payload evidence
- payload option schema โหลดหลังมนุษย์เลือก allowlisted payload
- option name/type/port range ต้องตรง schema
- `decision.confirmed: skip` ต้องมี reason
- execution mode ต้องรองรับ capability ของ module
- human value ถูก tag `HUMAN_ATTACK_FORM` / `HUMAN_CONFIRMED`
- stale revision/base SHA ถูกปฏิเสธ

ถ้ายัง unresolved ระบบออก revision ถัดไป ไม่ยอมผ่านเท่าที่กรอก. เมื่อพร้อม `EXPLOIT_CONFIG_BEFORE` เก็บ lineage: `resolver_sha256`, `form_sha256`, `submission_sha256`, `previous_config_sha256`, `revision`

Source: `src/kalama/resolution/submission.py:29-300`, `src/kalama/resolution/confirmation_orchestrator.py:88-353`

## 9. Before Exploit และ oracle

Before Exploit อ่านเฉพาะ config artifact ที่ file/SHA/schema/run/phase/revision/lineage ถูกต้อง แล้ว validate config และ environment binding ซ้ำก่อน execute

```mermaid
flowchart TD
    EC["EXPLOIT_CONFIG_BEFORE"] --> CI["verify artifact + lineage"]
    CI --> CV["validate config again"]
    CV --> CE["validate committed environment"]
    CE --> RE["runtime environment validation"]
    RE --> PRE["allowlisted preconditions / pre-attack"]
    PRE --> CHK["optional check"]
    PRE --> EXP["approved exploit/auxiliary action"]
    EXP --> SES["session attribution / impact probe"]
    CHK --> ORA["conservative oracle"]
    SES --> ORA
    ORA --> AB["ATTACK_BEFORE"]
```

precondition/pre-attack target ถูกจำกัดเป็น `victim`, `victim-after`, `kalama-workbench`, `msf-resolver-host`

```mermaid
flowchart TD
    E["Attempt evidence"] --> A{"attributable session?"}
    A -- yes --> V["VULNERABLE"]
    A -- no --> D{"deterministic impact?"}
    D -- yes --> VI["VULNERABLE"]
    D -- no --> C{"check-only?"}
    C -- yes --> CP{"check verdict"}
    CP -->|positive| VC["VULNERABLE / CHECK_ONLY"]
    CP -->|safe| NC["NOT_VULNERABLE / CHECK_ONLY"]
    CP -->|other| IC["INCONCLUSIVE"]
    C -- no --> N{"complete negative observation?"}
    N -- yes --> NV["NOT_VULNERABLE"]
    N -- no --> X["NOT_EVALUATED / INCONCLUSIVE"]
```

Positive check ระหว่าง exploit protocol ไม่พอเป็น exploit success ถ้าไม่มี attributable session หรือ deterministic impact. `ATTACK_BEFORE` จึงเก็บ attempt, environment validation, check/exploit/session/impact evidence, oracle และ metric eligibility แยกกัน

Patch Planning จะรับเฉพาะ disposition `EXPLOIT_SUCCEEDED` หรือ `USER_CONFIRMED_IMPACT`; `CHECK_ONLY`, `INCONCLUSIVE`, `EXPLOIT_FAILED`, environment error และ skipped entry ไม่เข้า remediation target set

Source: `src/kalama/execution/orchestrator.py:77-229`, `src/kalama/execution/attempt.py:123-285`, `src/kalama/execution/oracle.py:16-105`

## 10. Patch Planning boundary และ target selection

Patch Planning โหลดและตรวจ integrity ของ `ATTACK_BEFORE`, `TOP30_BEFORE`, `TRIVY_BEFORE`. ทุก attack CVE ต้องอยู่ใน Top-30 และ disposition ต้องอยู่ใน allowlist

```mermaid
flowchart LR
    AB["ATTACK_BEFORE"] --> G["Integrity gate"]
    T30["TOP30_BEFORE"] --> G
    TB["TRIVY_BEFORE"] --> G
    G --> V{"SHA/schema/run/phase valid?"}
    V -- no --> F["FAILED_FATAL\nPATCH_INPUT_INTEGRITY_ERROR"]
    V -- yes --> S["select dispositions"]
    S -->|"EXPLOIT_SUCCEEDED\nUSER_CONFIRMED_IMPACT"| TARGET["remediation targets"]
    S -->|อื่น ๆ| EXCLUDE["excluded from patch target set"]
```

ถ้าไม่มี confirmed-impact CVE ระบบสร้าง empty plan และหยุดด้วย `NO_EXPLOIT_CONFIRMED_REMEDIATION_TARGETS`; scanner finding เพียงอย่างเดียวไม่ทำให้เกิด patch

Source: `src/kalama/remediation/orchestrator.py:76-184`, `src/kalama/remediation/orchestrator.py:282-295`

## 11. CVE ถูก group เป็น Patch Action อย่างไร

Planner group ตาม package identity ไม่ใช่สร้างหนึ่ง action ต่อ CVE เสมอ

```mermaid
flowchart TD
    S["confirmed-impact CVEs"] --> O["lookup occurrences in TOP30_BEFORE"]
    O --> K{"package_purl?"}
    K -- yes --> PK["key = package_purl"]
    K -- no --> N{"package_name?"}
    N -- yes --> NK["key = package_name"]
    N -- no --> U["unresolved:CVE-ID\nPACKAGE_MAPPING_UNRESOLVED"]
    PK --> G["group by package_key"]
    NK --> G
    G --> M["target_cves"]
    G --> I["installed versions"]
    G --> F["scanner fixed_versions"]
    G --> E["ecosystem"]
    G --> INC["incidental_cves"]
    M --> P["provider.candidate"]
    I --> P
    F --> P
    E --> P
    P --> A["PatchAction patch-001..."]
```

- PURL มี precedence เหนือ package name
- confirmed CVE หลายตัวของ package เดียวกันรวมเป็น action เดียว
- `target_cves` คือ CVE ที่มี confirmed impact
- `incidental_cves` คือ CVE อื่นใน Top-30 ของ package เดียวกัน ใช้วัด side effect
- `before_versions`/`scanner_fixed_versions` มาจาก occurrence evidence
- action เรียงด้วย rank ต่ำสุดของกลุ่มแล้วตาม package key

Source: `src/kalama/remediation/planner.py:22-117`, `src/kalama/remediation/models.py:94-137`

## 12. Remediation discovery และ candidate composition

Production runtime ประกอบ provider เป็นชั้น:

```mermaid
flowchart TD
    RT["ProductionRuntime"] --> S["RemediationDiscoveryService"]
    S --> OSP["OsPackageProvider\ntarget package/runtime metadata"]
    S --> SB["SourceBuildProvider\nKALAMA_SOURCE_ROOT + manifests"]
    S --> RC["RepositoryContextResolver\ntarget filesystem"]
    S --> REG["RegistriesProvider\noptional KALAMA_REGISTRY_RESOLVER"]
    REG --> VERIFY["RegistryMetadataVerifier"]
    S --> AUTO["AutomaticRemediationProvider"]
    AUTO --> KNOW["KnowledgeRemediationProvider"]
    KNOW --> PLANNER["build_patch_plan"]
```

Routing:

- OS package → `OsPackageProvider`
- language/source package → `SourceBuildProvider`
- unmatched type → unresolved; ไม่เดา provider
- PURL normalize ก่อนเรียก provider; malformed PURL เป็น invalid request
- fixed version แต่ละค่ามี discovery request แยกเพื่อรักษา provenance
- registry resource ต้องผ่าน metadata verification; provider response อย่างเดียวอาจคง `PARTIAL`/`UNVERIFIED`

`RemediationCandidate` ประกอบได้จาก `target_version`, `fix_type`, `strategy`, source authority/identifier/URL/checksum, `trusted`, branch/fallback semantics, build system/EOL, classification/status/readiness และ `evidence[]`. Automatic discovery ตั้ง `trusted=False`: เป็น suggestion พร้อม provenance ไม่ใช่ human confirmation

Knowledge layer เรียก deterministic provider ก่อน แล้ว lookup compatible record ชนิด `remediation`:

- deterministic value ชนะ
- knowledge เติมเฉพาะช่องว่าง
- compatible record แนบ evidence
- related แต่ incompatible record ไม่เติมค่า; แนบ `compatibility=MISMATCH` ให้ reviewer เห็น

ถ้ามี discovery result ระบบพยายามเขียน `REMEDIATION_DISCOVERY` เพื่อ audit request/provider/verification/missing evidence. Supporting artifact เขียนไม่ได้จะไม่ล้ม Patch Plan หลัก

Source: `src/kalama/runtime.py:322-337`, `src/kalama/remediation/discovery/service.py:219-328`, `src/kalama/remediation/discovery/service.py:358-470`, `src/kalama/remediation/knowledge.py:8-56`

## 13. Patch readiness และ Patch Form

Planner สร้าง reason เมื่อ candidate ยังไม่พร้อม:

| Reason | ความหมาย |
|---|---|
| `PACKAGE_MAPPING_UNRESOLVED` | ไม่มี package identity |
| `FIX_TYPE_UNRESOLVED` | ระบุชนิด fix ไม่ได้ |
| `TARGET_VERSION_UNRESOLVED` | ไม่มี target version |
| `ARTIFACT_SOURCE_UNRESOLVED` | source ไม่ trusted/ไม่มี authority |
| `PATCH_STRATEGY_UNRESOLVED` | ยังเลือก strategy ไม่ได้ |
| `BRANCH_SEMANTICS_UNRESOLVED` | ไม่รู้ว่า version อยู่ branch เดิมหรือไม่ |
| `MAJOR_VERSION_CONFIRMATION_REQUIRED` | fallback ข้าม major ต้องยืนยัน |
| `BUILD_PLAN_REQUIRES_HUMAN_INPUT` | source build ขาด source/build system |
| `EOL_DATA_LIMITATION` | EOL และไม่มี candidate ที่พอเชื่อถือได้ |

มี reason อย่างน้อยหนึ่งข้อ → action เป็น `WAITING_FOR_USER_INPUT`; action ใดรออยู่ → plan ทั้งก้อนรอ Patch Form

```mermaid
flowchart TD
    C["Candidate"] --> Q1{"fix type?"}
    Q1 --> Q2{"target version?"}
    Q2 --> Q3{"trusted source + authority?"}
    Q3 --> Q4{"strategy?"}
    Q4 --> Q5{"branch/major semantics?"}
    Q5 --> Q6{"source-build inputs?"}
    Q6 -->|ครบ| R["READY_FOR_PATCH_EXECUTION"]
    Q1 -->|missing| W["WAITING_FOR_USER_INPUT"]
    Q2 -->|missing| W
    Q3 -->|missing| W
    Q4 -->|missing| W
    Q5 -->|unresolved| W
    Q6 -->|missing| W
```

`PATCH_PLAN` เก็บ input references, policy (`SAME_BRANCH`, fallback `LATEST_UPSTREAM`, major change requires confirmation), source image identity และ planned names `kalama/<name>:patched-<run_id>`, `victim-after-<run_id>`, `patch-workspace-<run_id>`

Source: `src/kalama/remediation/planner.py:74-117`, `src/kalama/remediation/orchestrator.py:185-214`

## 14. Patch LLM hook: มีใน code แต่ production ยังไม่ได้ wire

`PatchPlanningOrchestrator` มี optional hook ที่ออกแบบให้ prefill suggestion เท่านั้นและ fail แบบ nonfatal. แต่ `_patch_plan_provider()` ใน `ProductionRuntime` ปัจจุบันส่งเพียง store กับ knowledge-aware remediation provider โดยไม่ได้ส่ง `guidance_service`, `guidance_collector`, `knowledge_store` หรือ `evidence_config` ให้ patch hook

```mermaid
flowchart LR
    P["PatchPlanningOrchestrator"] --> G{"guidance_service?"}
    G -- "production: None" --> F["deterministic + knowledge Patch Form"]
    G -- "custom/tests: configured" --> L["optional Patch LLM prefill"]
    L --> F
```

ดังนั้นการมี `patch_llm.py` ไม่ได้แปลว่า production CLI กำลังเรียก LLM ฝั่ง patch อยู่ นี่คือ implementation fact ของ source ปัจจุบัน

Source: `src/kalama/remediation/orchestrator.py:44-56`, `src/kalama/remediation/orchestrator.py:236-271`, `src/kalama/runtime.py:322-337`

## 15. Patch Form submission และ revision loop

Patch Form แสดงเฉพาะ action ที่รอ input โดยมี `fix_type`, target version, artifact source/identifier/checksum/build system/replacement image, strategy, command, validation command, execution target, major-version approval, disposition และ reason

```mermaid
sequenceDiagram
    participant H as Human
    participant P as PatchConfirmationOrchestrator
    participant S as State/Artifacts
    participant V as Plan validator

    H->>P: submit Patch Form revision N
    P->>S: load current PATCH_PLAN + PATCH_FORM
    P->>P: verify schema/run/phase/revision/base SHA
    P->>P: reject immutable suggestion/evidence tampering
    P->>P: apply explicit confirmed fields
    P->>V: recompute action status + plan readiness
    P->>S: immutable submission snapshot
    P->>S: write PATCH_PLAN revision N + provenance
    alt still waiting
      P->>S: write Patch Form revision N+1
      P-->>H: WAITING_FOR_USER_INPUT
    else ready or explicitly skipped
      P-->>H: PAUSED / STEP_5_PATCH_EXECUTION
    end
```

กติกาหลัก:

- action ID, target CVEs, package evidence, input reasons และ suggestion evidence แก้ไม่ได้
- `SKIP_OUT_OF_SCOPE` ต้องมี reason
- target/source/checksum/command ต้องเป็น typed non-empty value
- execution target ยอมรับเฉพาะ `patch-workspace`
- confirmed fields ถูกบันทึกใน `human_confirmed_fields`
- stale form/base SHA ถูกปฏิเสธ
- plan revision ใหม่เก็บ `previous_patch_plan_sha256`, `patch_form_sha256`, `submission_sha256`

Source: `src/kalama/remediation/confirmation.py:26-139`, `src/kalama/remediation/confirmation_orchestrator.py:43-113`

## 16. Patch Execution แบบละเอียด

เริ่มได้เฉพาะ plan ที่ `READY_FOR_PATCH_EXECUTION`, state อยู่ boundary ถูกต้อง และ source image identity ใน plan ตรง target เดิม

```mermaid
sequenceDiagram
    participant O as PatchExecutionOrchestrator
    participant S as State/PATCH_PLAN
    participant B as DockerPatchBackend
    participant W as patch-workspace
    participant I as patched image
    participant A as victim-after-RUN_ID

    O->>S: verify plan/SHA/schema/run/phase/source
    O->>O: compute attempt number + retry lineage
    O->>B: inspect source image
    B-->>O: source identity
    O->>O: reject source mismatch
    alt all actions are image replacement
      O->>B: resolve prebuilt image
      B-->>O: replacement identity + evidence
    else workspace patch
      O->>B: prepare patch workspace
      B-->>W: workspace identity
      loop executable actions
        O->>B: execute action with timeout
        B-->>O: command evidence
      end
      opt validation command exists
        O->>B: execute validation
        B-->>O: validation evidence
      end
      O->>B: finalize patched image
      B-->>I: new image identity
    end
    O->>B: verify source image preserved
    O->>B: create after target on kalama-net
    B-->>A: container/image/network/IP facts
    O->>O: verify phase/name/network
    O->>S: immutable PATCH_RESULT attempt N
    O->>S: persist patched_image + after_target
```

### Attempt และ retry lineage

เลข attempt หา max จาก current artifacts, artifact history และ files on disk แล้วบวกหนึ่ง ป้องกัน overwrite/reuse. Retry เก็บ `retry_of`, reason และ mode

### Action execution

execute เฉพาะ action ที่ `disposition == EXECUTE` และ `status == READY_FOR_PATCH_EXECUTION`. ถ้า action หนึ่ง fail action ถัดไปบันทึก `NOT_EXECUTED`; failed `PATCH_RESULT` ถูก publish ก่อน run กลายเป็น `FAILED_FATAL`

ต่อ action เก็บ action/target/incidental CVEs, strategy, attempt, source/workspace, timestamps, result, command evidence และ remediation effect (`COMMAND_SUCCEEDED`, `COMMAND_FAILED`, bounded `NO_OP`)

### Image/target invariants

- validation command ถ้ามีต้องสำเร็จ
- patched reference ต้องตรง `planned_after.image_reference`
- patched image ID ต้องต่างจาก source
- source image ต้องยังอยู่
- after target ต้องชื่อ `victim-after-RUN_ID`, `phase=after`, network=`kalama-net`

`PATCH_RESULT` เก็บ plan reference/revision, source image, actions, patched image, after target, validation/finalize/start evidence, errors และ `remediation_verified=false`. Command สำเร็จยังไม่พิสูจน์ว่า CVE หาย ต้องรอ After Scan และ Re-exploit

Source: `src/kalama/remediation/execution_orchestrator.py:23-174`

## 17. Artifact chain และ trust boundaries

```mermaid
flowchart TD
    T30["TOP30_BEFORE\nSHA A"] --> R["RESOLVER_BEFORE\nrecords SHA A"]
    R --> AF["ATTACK_FORM r1\nbase resolver SHA"]
    AF --> AS["ATTACK_FORM_SUBMISSION\nimmutable"]
    AS --> EC["EXPLOIT_CONFIG_BEFORE\nresolver/form/submission lineage"]
    EC --> AB["ATTACK_BEFORE\nconfig path/SHA/revision"]
    AB --> PP["PATCH_PLAN\ninput references"]
    T30 --> PP
    TB["TRIVY_BEFORE"] --> PP
    PP --> PF["PATCH_FORM r1\nbase plan SHA"]
    PF --> PS["PATCH_FORM_SUBMISSION\nimmutable"]
    PS --> PPR["PATCH_PLAN revision\nprevious/form/submission lineage"]
    PPR --> PR["PATCH_RESULT attempt N\nplan path/SHA/revision"]
```

- SHA/schema/run/phase ป้องกัน artifact substitution
- base SHA/revision ป้องกัน stale human decision
- candidate/payload/option allowlist ป้องกันค่าที่ discovery ไม่รองรับ
- environment binding ป้องกัน execute กับ target คนละตัว
- oracle แยก transport completion ออกจาก empirical impact
- patch provenance ผูก action กลับ confirmed impact และ scanner occurrence
- immutable attempt result ป้องกัน retry overwrite evidence เดิม

## 18. Failure matrix

| จุด | Failure | ผล |
|---|---|---|
| Resolver input | Top-30 missing/hash/schema/run mismatch | `FAILED_FATAL / ARTIFACT_INTEGRITY_ERROR` |
| MSF discovery | backend query error | CVE `ENVIRONMENT_ERROR`; systemic error อาจ fail Resolver |
| LLM | no evidence/provider/parse/validator failure | nonfatal; manual Attack Form |
| Attack Form | stale/tampered/unknown candidate/option | ไม่ execute; อยู่ human gate/error path |
| Before Exploit | config lineage invalid | `FAILED_FATAL / CONFIG_ARTIFACT_INTEGRITY_ERROR` |
| Before Exploit | environment mismatch | error/inconclusive ไม่ใช่ success |
| MSF backend | unavailable ระหว่าง attempt | publish evidence ที่มีแล้ว `FAILED_FATAL` |
| Patch input | Attack/Top-30/Trivy mismatch | `FAILED_FATAL / PATCH_INPUT_INTEGRITY_ERROR` |
| Discovery | ไม่มี provider/evidence | action รอ Patch Form |
| Discovery artifact | supporting artifact เขียนไม่ได้ | nonfatal ต่อ Patch Plan |
| Patch Form | stale/tampered/invalid command/source | ไม่ execute |
| Patch action/validation | command fail | immutable failed `PATCH_RESULT`, `FAILED_FATAL` |
| Image/target | identity/invariant mismatch | failed result, `FAILED_FATAL` |

## 19. Source map

| เรื่อง | Source หลัก |
|---|---|
| Resolver orchestration | `src/kalama/resolution/orchestrator.py` |
| Top-30 parse/per-CVE analysis | `src/kalama/resolution/resolver_stage.py` |
| MSF discovery/ranking | `src/kalama/resolver/core.py`, `backend.py` |
| Exploit config | `src/kalama/resolver/config.py`, `config_models.py` |
| Attack Form | `src/kalama/resolution/artifacts.py`, `submission.py`, `confirmation_orchestrator.py` |
| LLM scheduling/validation | `src/kalama/resolution/llm_fields.py`, `src/kalama/guidance/validator.py` |
| Before exploit/oracle | `src/kalama/execution/orchestrator.py`, `attempt.py`, `oracle.py` |
| Patch planning | `src/kalama/remediation/orchestrator.py`, `planner.py`, `models.py` |
| Remediation discovery | `src/kalama/remediation/discovery/` |
| Patch knowledge | `src/kalama/remediation/knowledge.py` |
| Patch Form | `src/kalama/remediation/confirmation.py`, `confirmation_orchestrator.py` |
| Patch execution | `src/kalama/remediation/execution_orchestrator.py`, `docker_backend.py` |
| Production wiring | `src/kalama/runtime.py` |
