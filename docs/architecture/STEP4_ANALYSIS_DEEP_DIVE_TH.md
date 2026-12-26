# Step4Analysis: ผล Resolver สาย deterministic แบบลงลึก

เอกสารนี้อธิบายว่า `Step4Analysis` เกิดขึ้นอย่างไร ดึง field ใดจากที่ใด ประกอบเป็นอะไร และตัดสินสถานะอย่างไร

## สรุปหนึ่งประโยค

`Step4Analysis` คือผลรวมแบบ immutable ของการวิเคราะห์ CVE ทุกตัวใน Top-30: ระบบค้นหา Metasploit module, จัดอันดับ, สร้างร่าง `ExploitConfig`, validate แล้วเก็บผลต่อ CVE เป็น `ResolverCVEResult`.

มัน **ไม่ใช่** ตัว orchestrator, ไม่เรียก LLM, ไม่ยืนยันแทนมนุษย์, และไม่ execute exploit.

```mermaid
flowchart LR
    T["TOP30_BEFORE"] --> I["RankedCVEInput"]
    F["RunState target.facts"] --> TF["TargetFacts"]
    I --> P["analyze_cves"]
    TF --> P
    P --> D["discover_cve"]
    D --> R["rank_discovery_candidates"]
    R --> C["build_exploit_config"]
    C --> V["validate_exploit_config"]
    V --> X["ResolverCVEResult ต่อ CVE"]
    X --> A["Step4Analysis"]
```

ตัว orchestrator คือ `ResolverOrchestrator.run()`. มันเตรียม input, เรียก processor ให้ได้ `Step4Analysis`, แล้วค่อยเขียน Resolver artifact, เรียก Knowledge/LLM guidance แบบ optional และสร้าง Attack Form หากต้องให้คนยืนยัน.

Source: `src/kalama/resolution/orchestrator.py:158-329`, `src/kalama/resolution/resolver_stage.py:87-108`

---

## 1. รูปร่างข้อมูลจริง

`Step4Analysis` มี field เดียว:

```python
@dataclass(frozen=True)
class Step4Analysis:
    cves: tuple[ResolverCVEResult, ...]
```

แต่ละ item ใน `cves` คือผลของ CVE หนึ่งตัว:

```python
@dataclass(frozen=True)
class ResolverCVEResult:
    input: RankedCVEInput
    status: ResolverCVEStatus
    discovery: DiscoveryResult | None
    ranking: CandidateRankingResult | None
    exploit_config: ExploitConfig | None
    validation: ConfigValidationResult | None
    errors: tuple[str, ...]
```

```mermaid
classDiagram
    class Step4Analysis {
      +tuple cves
      +needs_form bool
      +summary() dict
    }
    class ResolverCVEResult {
      +RankedCVEInput input
      +ResolverCVEStatus status
      +DiscoveryResult discovery
      +CandidateRankingResult ranking
      +ExploitConfig exploit_config
      +ConfigValidationResult validation
      +tuple errors
    }
    Step4Analysis "1" *-- "0..N" ResolverCVEResult
```

Source: `src/kalama/resolution/models.py:22-71`

### 1.1 `input`: CVE นี้มาจากไหน

`RankedCVEInput` ถูก parse จาก `TOP30_BEFORE.ranked_cves[]` เท่านั้น:

| Field | ที่มา | ใช้ทำอะไร |
|---|---|---|
| `rank` | `ranked_cves[].rank` | รักษาลำดับความสำคัญ |
| `cve_id` | `ranked_cves[].cve_id` | key หลักในการค้นหา MSF module |
| `occurrences` | `ranked_cves[].occurrences` | รักษา package/version lineage เพื่อ artifact และ Knowledge lookup ภายหลัง |

Parser บังคับว่า rank ต้องต่อเนื่องจาก 1, CVE ต้องขึ้นต้น `CVE-`, ห้ามซ้ำ และ `occurrences` ต้องเป็น list ของ object. ถ้าผิด จะไม่เข้าสู่ Step4Analysis.

Source: `src/kalama/resolution/resolver_stage.py:53-72`, `src/kalama/resolution/orchestrator.py:111-142`

### 1.2 `status`: สถานะของ CVE หลัง deterministic pass

| Status | เกิดเมื่อ |
|---|---|
| `NO_MSF_MODULE` | ค้นหาแล้วไม่พบ module |
| `ENVIRONMENT_ERROR` | discovery backend/query มี error |
| `READY_TO_EXECUTE` | validate ผ่านทุกเงื่อนไข |
| `WAITING_FOR_USER_INPUT` | มี module ที่เสนอได้ แต่ยังต้อง confirmation |
| `UNRESOLVED_CONFIG` | ประกอบ config ไม่พอ หรือมี unknown prerequisite |
| `USER_SKIPPED` | ใช้ใน result/revision ภายหลัง ไม่ได้ถูกสร้างจาก initial `analyze_cves()` |

```mermaid
flowchart TD
    D{"discovery status"}
    D -- NO_MSF_MODULE --> N["NO_MSF_MODULE"]
    D -- ENVIRONMENT_ERROR --> E["ENVIRONMENT_ERROR"]
    D -- FOUND --> V{"validation"}
    V -- ready + READY_TO_EXECUTE --> R["READY_TO_EXECUTE"]
    V -- READY_FOR_CONFIRMATION --> W["WAITING_FOR_USER_INPUT"]
    V -- otherwise --> U["UNRESOLVED_CONFIG"]
```

Source: `src/kalama/resolution/resolver_stage.py:75-84`

---

## 2. Input ก่อนวน CVE

ก่อนเรียก `analyze_cves()` orchestrator ตรวจว่า run อยู่ที่ Step 4 continuation boundary, Step 2 และ Step 3 สำเร็จ, มี `TOP30_BEFORE`, และมี `target.facts`. จากนั้นตรวจ SHA-256 ของ Top-30 artifact ก่อน parse.

```mermaid
sequenceDiagram
    participant S as RunState
    participant O as ResolverOrchestrator
    participant A as TOP30_BEFORE JSON
    participant P as Step4 processor

    O->>S: ตรวจ state และ stage
    O->>A: ตรวจ path, SHA-256, schema, run_id, phase
    O->>A: parse ranked_cves
    O->>S: อ่าน target.facts
    O->>P: inputs + TargetFacts
    P-->>O: Step4Analysis
```

Source: `src/kalama/resolution/orchestrator.py:111-187`

### 2.1 `TargetFacts`: field ที่ดึงจาก `state.target.facts`

`target_facts_from_state()` แปลง raw state เป็น resolver model และ sort port lists เพื่อให้ผล deterministic.

| `TargetFacts` field | Raw state field | หมายเหตุ |
|---|---|---|
| `run_id` | argument `run_id` | ไม่ได้อ่านจาก target facts |
| `container_name` | `container_name` | identity |
| `container_id` | `container_id` | identity |
| `image` | `requested_image_reference` | ใช้กับ image-specific `TARGETURI_HINTS` |
| `image_id` | `image_id` | identity |
| `image_digest` | `image_digest` | identity |
| `network` | `network` | ใช้ resolve MSF IP |
| `ip_address` | `ip_address` | ผูก `RHOSTS` |
| `observed_ports` | `listening_ports[].container_port/protocol/address` | runtime evidence |
| `published_ports` | `published_ports[].container_port/host_port/protocol/host_ip` | metadata/evidence |
| `exposed_ports` | `exposed_ports[].container_port/protocol` | image metadata/evidence |
| `reachable_ports` | `reachable_ports[]` | runtime evidence |
| `platform` | `platform` ถ้าเป็น string | ตรวจ module platform compatibility |

เฉพาะ `container_port` ที่เป็น integer ถูกเก็บจาก listening/exposed/published lists. ค่า boolean ไม่ผ่าน `reachable_ports` filter. Field port ถูก sort ก่อนสร้าง tuple.

Source: `src/kalama/resolution/resolver_stage.py:18-50`

### 2.2 เติม `msf_ip` อย่างไร

ถ้า backend มี `resolve_msf_ip` และ target มี `network`, `analyze_cves()` จะเรียก resolver ด้วย `(msf_container, target_facts.network)`. ถ้าเกิด `OSError`, `RuntimeError` หรือ `ValueError`, จะใช้ `msf_ip=None` แล้ววิเคราะห์ต่อ ไม่ทำให้ Step4 ทั้งชุดล้ม.

`msf_ip` ใช้สร้าง suggestion ของ `LHOST` เท่านั้น. ไม่ใช่การยืนยัน LHOST.

Source: `src/kalama/resolution/resolver_stage.py:87-94`, `src/kalama/resolver/config.py:267-280`

---

## 3. วงจรต่อหนึ่ง CVE

สำหรับทุก `RankedCVEInput` ระบบทำตามลำดับตายตัวนี้:

```python
discovery = discover_cve(item.cve_id, msf_container, backend)
ranking = rank_discovery_candidates(discovery, target_facts)
config = build_exploit_config(discovery, ranking, target_facts, EnvironmentPhase.BEFORE)
validation = validate_exploit_config(config)
status = _classify(discovery, validation)
```

ถ้าขั้นใดโยน exception ที่ไม่ถูก handle ภายใน `discover_cve()`, CVE นั้นได้ `UNRESOLVED_CONFIG` พร้อม `errors=["<ExceptionType>: <message>"]`. CVE อื่นยังทำต่อ.

Source: `src/kalama/resolution/resolver_stage.py:95-108`

```mermaid
flowchart TD
    I["RankedCVEInput\nrank, cve_id, occurrences"] --> D["DiscoveryResult"]
    D --> R["CandidateRankingResult"]
    R --> C["ExploitConfig draft"]
    C --> V["ConfigValidationResult"]
    V --> S["ResolverCVEStatus"]
    I --> X["ResolverCVEResult"]
    D --> X
    R --> X
    C --> X
    V --> X
    S --> X
```

---

## 4. Discovery: `discover_cve()` สร้าง `DiscoveryResult` อย่างไร

Discovery ตอบคำถามว่า “สำหรับ CVE นี้ มี Metasploit module candidate อะไร และ metadata ที่ query ได้มีอะไรบ้าง” ไม่ได้เลือก candidate และไม่ตัดสินว่าจะ execute.

### 4.1 แหล่งหา module path

```mermaid
flowchart TD
    C["CVE ID"] --> CACHE["metadata cache"]
    C --> FIXTURE["approved lab fixtures"]
    CACHE --> Q{"cache มี candidate?"}
    Q -- yes --> BASE["ใช้ cache candidates"]
    Q -- no, cache ไม่มีเลย --> LIVE["msfconsole search"]
    Q -- no, cache มีแต่ไม่ match --> EMPTY["ไม่มี stock candidate"]
    LIVE --> BASE
    FIXTURE --> MERGE["merge fixture"]
    BASE --> MERGE
    EMPTY --> MERGE
    MERGE --> INTROSPECT["query module metadata"]
    INTROSPECT --> OUT["DiscoveryResult"]
```

ลำดับจริง:

1. `load_cache()` โหลด cache ได้ `dict` หรือ `None`.
2. `find_from_cache(cache, cve_id)` หา candidate จาก cache.
3. `search_fixtures(cve_id, msf_container)` หา approved lab fixture ถ้า backend รองรับ.
4. ถ้า cache มี candidate ใช้ candidate จาก cache.
5. ถ้า cache เป็น `None` เท่านั้น จึง fallback ไป `search_live(cve_id, msf_container)`.
6. ถ้า cache มีอยู่แต่ไม่ match CVE นั้น จะไม่ live-search และ stock candidate เป็น empty.
7. merge approved fixture เข้ามา.
8. query live metadata ของทุก fullname ผ่าน `query_modules()` และหา compatible payload ผ่าน `query_payloads()` หากมี.

การ collision ระหว่าง stock discovery และ fixture ไม่ถูกแทนที่เงียบ ๆ. ถ้า collision ยังเหลือหลังเอา stale non-stock cache entry ออก จะ return `ENVIRONMENT_ERROR`.

Source: `src/kalama/resolver/core.py:77-130`

### 4.2 Field ใน `ModuleCandidate`

ต่อ fullname หนึ่งตัว ระบบประกอบ `ModuleCandidate` ดังนี้:

| Field | แหล่งและกติกา |
|---|---|
| `module_path` | fullname จาก candidate source |
| `rank` | `base.rank` ก่อน, fallback `live_entry.rank`, fallback `normal` |
| `disclosure_date` | `base` ก่อน, fallback live |
| `platform` | `base` ก่อน, fallback live |
| `targets` | `base` ก่อน, fallback live |
| `check_supported` | `base` ก่อน, fallback live |
| `references` | `base` ก่อน, fallback live |
| `options` | **live** `options[]` เท่านั้น; map เป็น `name`, `type`, `required`, `default` |
| `target_details` | live ก่อน, fallback base; เก็บเฉพาะ `{index: int, name: str}` |
| `default_target_index` | live ก่อน, fallback base; ต้องอยู่ใน target detail ที่ introspect ได้; ถ้ามี target เดียว ใช้ index นั้น |
| `payload_discovery_status` | `query_payloads` result; invalid enum แปลงเป็น `ERROR` |
| `payloads` | `query_payloads[].payloads[].name`; ตัด prefix `payload/`, ตัดชื่อซ้ำ |
| `discovery_source` | `metadata_cache`, `msfconsole_search` หรือ `lab_fixture` |
| `metadata_source` | `cache_description`/`lab_fixture` และ `live_msfconsole` หาก query สำเร็จ |
| fixture fields | อ่าน `base` ก่อน, fallback live |

หาก live query ของ fullname ใดมี `error`:

- error ถูกเก็บใน `DiscoveryResult.errors`
- ถ้าไม่มี base metadata จะตัด candidate ตัวนั้นออก
- ถ้ามี base metadata จะเก็บ candidate ต่อ แต่ `metadata_source` จะไม่มี `live_msfconsole`

สำคัญ: compatible payload ที่ discovery เก็บคือ allowlist ของชื่อ payload เท่านั้น. Schema ของ payload option จะยังไม่ถูกดึงจนกว่ามนุษย์เลือก payload ที่ allowlist รับได้.

Source: `src/kalama/resolver/core.py:132-226`

### 4.3 Discovery outcome

| เงื่อนไข | `DiscoveryResult.status` |
|---|---|
| ไม่มี fullname หลังหา cache/live/fixture | `NO_MSF_MODULE` |
| backend I/O, runtime หรือ input error | `ENVIRONMENT_ERROR` พร้อม errors |
| หา fullname ได้ แต่ไม่มี candidate ที่ introspect ได้ | `ENVIRONMENT_ERROR` |
| มี candidate อย่างน้อยหนึ่ง | `FOUND` |

Source: `src/kalama/resolver/core.py:119-130`, `src/kalama/resolver/core.py:132-226`

---

## 5. Ranking: `CandidateRankingResult` คิดคะแนนจากอะไร

Ranking จัดลำดับ candidate แบบ deterministic. มันไม่ได้เลือก module แบบยืนยัน และเลข score ไม่ใช่ exploitability score.

คะแนนแต่ละ candidate คือผลรวมของหลักฐานสี่ข้อ:

| Evidence | คะแนน | มาจาก |
|---|---:|---|
| `metasploit_rank` | `manual=0`, `low=1`, `average=2`, `normal=3`, `good=4`, `great=5`, `excellent=6` | `ModuleCandidate.rank` |
| `check_supported` | `+2` เมื่อ module advertise `check()` | module metadata |
| `rport_target_match` | `+2` เมื่อ default `RPORT` match port ที่ `observed` หรือ `reachable` | module option + target facts |
| `live_introspection` | `+1` เมื่อ metadata มี `live_msfconsole` | discovery metadata source |

```mermaid
flowchart LR
    M["ModuleCandidate"] --> A["MSF rank: 0..6"]
    M --> B["check support: 0 or 2"]
    M --> C["default RPORT"]
    T["TargetFacts ports"] --> C
    C --> D["runtime port match: 0 or 2"]
    M --> E["live metadata: 0 or 1"]
    A --> S["sum score"]
    B --> S
    D --> S
    E --> S
    S --> O["sorted candidates"]
```

### 5.1 Port evidence ที่ ranking เห็น

`_target_ports()` รวม port จาก 4 แหล่งพร้อม label:

| Target field | label |
|---|---|
| `observed_ports[].port` | `observed` |
| `published_ports[].container_port` | `published_container` |
| `published_ports[].host_port` | `published_host` |
| `exposed_ports[].port` | `exposed` |
| `reachable_ports[].port` | `reachable` |

แต่ `+2` ให้เฉพาะเมื่อ default `RPORT` ตรงกับ port ที่มี `observed` หรือ `reachable`. `EXPOSE` และ published-port อย่างเดียวเป็น weak metadata; ไม่พอให้คะแนน match.

### 5.2 Ambiguity

หลัง sort ตาม `(-score, module_path.casefold(), module_path)` ระบบตั้ง ambiguity ดังนี้:

- candidate เดียว: `SINGLE_CANDIDATE`
- ไม่มี candidate: `NO_CANDIDATES`
- candidate แรกและสองชี้คนละ default RPORT และทั้งคู่เป็น target port ที่ plausible: `AMBIGUOUS` เสมอ
- กรณีอื่น: gap ระหว่างสองอันดับแรก `>= 2` เป็น `CLEAR_WINNER`; ต่ำกว่า 2 เป็น `AMBIGUOUS`

tie-break จาก `module_path` มีไว้ทำ output ให้ stable. มันไม่เปลี่ยน ambiguity.

Source: `src/kalama/resolver/core.py:245-405`

---

## 6. Config builder: เปลี่ยน candidate ที่นำเป็น `ExploitConfig` อย่างไร

`build_exploit_config()` เลือก **top-ranked candidate เป็นฐานของร่าง config** แล้วเก็บ ranking ทั้งชุดไว้ใน config. นี่คือ draft ที่ conservative: ค่าเป็น `suggested` เป็นหลัก และจะ auto-confirm เฉพาะกรณี deterministic evidence แข็งพอ.

```mermaid
flowchart TD
    TOP["top-ranked candidate"] --> MOD["module selection"]
    TOP --> TAR["TARGET selection"]
    TOP --> OPT["module options + TARGETURI"]
    TOP --> PAY["payload allowlist"]
    TOP --> PRO["execution protocol"]
    TF["TargetFacts"] --> ENV["RHOSTS/RPORT/LHOST + identity"]
    TOP --> ENV
    MOD --> CFG["ExploitConfig"]
    TAR --> CFG
    OPT --> CFG
    PAY --> CFG
    PRO --> CFG
    ENV --> CFG
```

### 6.1 Module selection

| Ranking state | `module` value | source | confirmation |
|---|---|---|---|
| ไม่มี candidate | `value=None`, `suggested=None` | `UNSET` | `UNRESOLVED` |
| `SINGLE_CANDIDATE` | `value` และ `suggested_value` เป็น module path | `SINGLE_CANDIDATE` | `AUTO_CONFIRMED` |
| `CLEAR_WINNER` | `suggested_value` เป็น module path | `MODULE_RANKING` | `SUGGESTED` |
| `AMBIGUOUS` | `suggested_value` เป็น module path อันดับแรก | `MODULE_RANKING` | `SUGGESTED` |

แม้ `CLEAR_WINNER` ก็ยังเป็น suggestion. มีเพียง candidate เดียวเท่านั้นที่ auto-confirm module selection.

### 6.2 TARGET index/name

หาก module ไม่มี `targets`, target ไม่ required. ถ้ามี:

- มี `default_target_index` ที่อยู่ใน `target_details`: index และ name เป็น `suggested`, source `MODULE_DEFAULT`, required
- ไม่มี default แต่ `targets` มีชื่อเดียว: name เป็น `suggested`, source `SINGLE_CANDIDATE`, required
- ทุกกรณี target ยังต้อง human confirmation; ไม่มี auto-confirm

### 6.3 Module options และ `TARGETURI`

`candidate.options` ถูกสร้างจาก live MSF schema. ทุก option ได้ `ConfigOption(name, type, required, default, field)`:

- `RHOSTS`, `RPORT`, `LHOST`: ไม่ใช้ module default ตรง ๆ; field source เป็น `ENVIRONMENT_BINDING` แล้วไป resolve ใน environment section
- option อื่นที่มี default: default เป็น `suggested_value`, source `MODULE_DEFAULT`, สถานะ `SUGGESTED`
- option อื่นไม่มี default: `UNRESOLVED` พร้อม reason
- `TARGETURI`: แม้ module ทำให้ option นี้ optional, builder บังคับให้ `required=True` และ default ยังเป็น suggestion

จากนั้น lookup `TARGETURI_HINTS[(target_facts.image, candidate.module_path)]`. หาก match จะทับ `TARGETURI.suggested_value` ด้วย route ของ lab image เช่น `/orders/3`, source `TARGET_FACT`, แต่ยัง `SUGGESTED` อยู่.

### 6.4 Payload

สำหรับ module ที่เป็น `exploit/`:

- `payload.required=True`
- value เริ่ม unresolved เพราะ Step4 ไม่เลือก payload เอง
- `compatible_payloads` มาจาก discovery allowlist
- `compatibility_evidence` เป็น `live_msfconsole` เมื่อ candidate มี payload list
- payload option schema ยังว่างใน Step4 initial pass

สำหรับ `auxiliary/`, `run_exploit=False`; payload ไม่ required.

### 6.5 Execution protocol

| Candidate property | Protocol field |
|---|---|
| `check_supported` | `check_supported` และ `run_check` |
| `module_path` ขึ้นต้น `exploit/` | `run_exploit=True` |
| module อื่น | `run_exploit=False` |
| ทุก candidate ที่มี | `confirmation_status=SUGGESTED` |

### 6.6 Environment binding

| Field | ลอจิก | ผล |
|---|---|---|
| `RHOSTS` | มี `target_facts.ip_address` | value/suggested เป็น IP, `TARGET_FACT`, `AUTO_CONFIRMED` |
| `RHOSTS` | ไม่มี IP | unresolved |
| `LHOST` | มี `target_facts.msf_ip` | suggested เป็น MSF IP, `TARGET_FACT`, `SUGGESTED` |
| `RPORT` | มี runtime port เดียว และตรง module default | value/suggested เป็น port, `TARGET_FACT`, `AUTO_CONFIRMED` |
| `RPORT` | มี runtime port เดียว แต่ module ไม่มี default | suggested จาก runtime port |
| `RPORT` | มีหลาย runtime port | suggest default เฉพาะเมื่อ default อยู่ในนั้น; ไม่ auto-confirm |
| `RPORT` | ไม่มี runtime port แต่ module มี default | suggested จาก default |
| `RPORT` | ไม่มีหลักฐาน | unresolved |

runtime port สำหรับ auto-confirm `RPORT` คือ union ของ `reachable_ports` และ `observed_ports` เท่านั้น. Exposed/published ports ไม่พอ เพราะไม่พิสูจน์ว่าบริการกำลังฟังใน victim.

Source: `src/kalama/resolver/config.py:35-282`, `src/kalama/resolver/config.py:466-512`

---

## 7. Validator: เปลี่ยน config draft เป็น readiness

`validate_exploit_config()` ไม่เรียก external service. มันอ่าน config แล้วสร้าง list ของ `ConfigValidationIssue`.

```mermaid
flowchart TD
    C["ExploitConfig"] --> M{"module discovered and confirmed?"}
    M --> T{"TARGET confirmed?"}
    T --> U{"TARGETURI + required options confirmed?"}
    U --> E{"RHOSTS/RPORT bound?"}
    E --> P{"protocol + payload confirmed?"}
    P --> Q{"platform/local prerequisites known?"}
    Q --> R["ConfigValidationResult"]
    R --> S["READY_TO_EXECUTE / READY_FOR_CONFIRMATION / UNRESOLVED / UNKNOWN"]
```

Validator ตรวจหลัก ๆ ดังนี้:

| กลุ่ม | ตัวอย่าง issue |
|---|---|
| discovery/module | `DISCOVERY_ERROR`, `NO_MSF_MODULE`, `AMBIGUOUS_MODULE`, `MODULE_CONFIRMATION_REQUIRED` |
| target/option | `TARGET_REQUIRED`, `TARGETURI_REQUIRED`, `MODULE_OPTION_REQUIRED` |
| environment | `ENVIRONMENT_RHOSTS_REQUIRED`, `ENVIRONMENT_RPORT_REQUIRED` |
| protocol/payload | `EXECUTION_PROTOCOL_REQUIRED`, `PAYLOAD_SELECTION_REQUIRED`, `PAYLOAD_OPTION_REQUIRED` |
| contextual safety | `TARGET_PLATFORM_UNKNOWN`, `EXECUTION_CONTEXT_UNKNOWN` |
| manual steps | `PRECONDITION_REQUIRED`, `PRE_ATTACK_REQUIRED` |

Readiness rule:

1. มี platform incompatibility/unknown หรือ local exploit prerequisite ไม่ evidenced: `UNKNOWN`
2. ไม่มี issue: `READY_TO_EXECUTE`
3. มี module value หรือ suggested module: `READY_FOR_CONFIRMATION`
4. นอกนั้น: `UNRESOLVED`

local exploit module ที่ path มี `/local/` จะไม่ ready เพียงเพราะ package ตรง CVE. ระบบไม่มี evidence ของ MSF session, session type, kernel relation หรือ module-specific local prerequisites จึงเป็น `UNKNOWN`.

Source: `src/kalama/resolver/config.py:309-463`

---

## 8. จาก `Step4Analysis` ไป artifact, guidance และ Attack Form

```mermaid
flowchart TD
    A["Step4Analysis"] --> RA["RESOLVER_BEFORE JSON"]
    A --> K["Knowledge lookup"]
    A --> L["LLM field scheduler optional"]
    K --> G["guidance_by_cve"]
    L --> G
    A --> Q{"analysis.needs_form?"}
    G --> F["Attack Form builder"]
    Q -- yes --> F
    Q -- no --> DONE["Step 4 succeeds or pauses"]
    F --> WAIT["WAITING_FOR_USER_INPUT"]
```

ลำดับสำคัญ:

1. `Step4Analysis` ถูกสร้างก่อน Knowledge/LLM guidance.
2. `RESOLVER_BEFORE` ถูก serialize จาก `Step4Analysis` โดยตรง.
3. Knowledge/LLM ใช้ `analysis` เป็น input เพื่อเสนอเฉพาะ field ที่ eligible/unresolved.
4. `guidance_by_cve` ถูกส่งเข้า `attack_form()` เป็น overlay; ไม่ mutate `Step4Analysis`.
5. Attack Form แสดงเฉพาะ CVE ที่ `WAITING_FOR_USER_INPUT` หรือ `UNRESOLVED_CONFIG`, มี config, และ module path เริ่ม `exploit/` หรือ `auxiliary/`.

`analysis.needs_form` เป็น true เมื่อมีอย่างน้อยหนึ่ง CVE ที่อยู่สอง status ข้างต้นและมีทั้ง config กับ validation. มันไม่สน guidance โดยตรง.

Source: `src/kalama/resolution/models.py:56-70`, `src/kalama/resolution/orchestrator.py:189-329`, `src/kalama/resolution/artifacts.py:44-181`

### 8.1 `guidance_by_cve` ต่างจาก `Step4Analysis` ตรงไหน

| เรื่อง | `Step4Analysis` | `guidance_by_cve` |
|---|---|---|
| เจ้าของ | deterministic resolver | Knowledge/LLM assist layer |
| สร้างเมื่อ | ทุก Step 4 run ที่ processor สำเร็จ | เมื่อมี compatible Knowledge และ/หรือ guidance service |
| เก็บอะไร | discovery, ranking, config, validation, status | accepted suggestions, provider/evidence metadata, issues |
| ใช้ทำอะไร | artifact หลัก, form eligibility, canonical base | เติม `suggested` ใน form |
| เปลี่ยน `confirmed` ได้ไหม | ไม่ได้ | ไม่ได้ |
| execute ได้ไหม | ไม่ได้ | ไม่ได้ |

Knowledge มี precedence เหนือ LLM เมื่อเสนอ field เดียวกัน. LLM ที่ scheduler พังเป็น nonfatal; resolver กับ form deterministic ยังไปต่อได้.

### 8.2 Overlay ลง Attack Form ทำอย่างไร

Form builder projection จาก `ExploitConfig` ก่อน แล้วใช้ guidance ได้เฉพาะ:

- `payload`
- `targeturi`
- `rport`
- `target.index` และ `target.name`

overlay เปลี่ยนได้เฉพาะ `suggested` และเฉพาะ destination ที่ `confirmed` ยังเป็น `None`. Form แถม provider/model/evidence pack/validation metadata ใน `guidance` section เพื่อ audit.

ดังนั้น relation ที่ถูกต้องคือ:

```text
Step4Analysis = canonical deterministic base
guidance_by_cve = optional suggestion overlay
Attack Form = projection(base) + overlay + human input
```

Source: `src/kalama/resolution/orchestrator.py:189-229`, `src/kalama/resolution/artifacts.py:49-181`

---

## 9. ตัวอย่างเดินข้อมูลหนึ่ง CVE

สมมติ Top-30 มี:

```yaml
rank: 4
cve_id: CVE-2024-XXXX
occurrences:
  - package_name: example-lib
    installed_version: 1.0
```

และ target facts มี:

```yaml
requested_image_reference: example/image:1.0
ip_address: 172.20.0.5
listening_ports:
  - container_port: 8080
    protocol: tcp
reachable_ports: [8080]
platform: linux/amd64
```

สมมติ discovery เจอ module เดียวที่มี default `RPORT=8080`, `TARGETURI=/`, `check_supported=true` และ payload allowlist.

ผลไล่ทีละชั้น:

```mermaid
sequenceDiagram
    participant T as Top-30
    participant D as Discovery
    participant R as Ranking
    participant C as Config builder
    participant V as Validator
    participant A as Step4Analysis

    T->>D: CVE-2024-XXXX
    D-->>R: 1 candidate, RPORT default 8080
    R-->>C: SINGLE_CANDIDATE
    C->>C: module auto-confirm
    C->>C: RHOSTS=172.20.0.5 auto-confirm
    C->>C: RPORT=8080 auto-confirm
    C->>C: TARGETURI=/ suggested
    C->>C: payload unresolved
    C-->>V: ExploitConfig
    V-->>A: WAITING_FOR_USER_INPUT
```

ตัวอย่าง config effect:

```yaml
module:
  value: exploit/example/module
  suggested_value: exploit/example/module
  source: SINGLE_CANDIDATE
  confirmation_status: AUTO_CONFIRMED

environment:
  rhosts:
    value: 172.20.0.5
    confirmation_status: AUTO_CONFIRMED
  rport:
    value: 8080
    confirmation_status: AUTO_CONFIRMED

targeturi:
  suggested_value: /
  confirmation_status: SUGGESTED

payload:
  value: null
  confirmation_status: UNRESOLVED
```

validator ยังออก `TARGETURI_REQUIRED`, `TARGET_REQUIRED` ถ้า module มี target, `PAYLOAD_SELECTION_REQUIRED`, และ `EXECUTION_PROTOCOL_REQUIRED` จนมนุษย์ยืนยัน. จึงได้ `READY_FOR_CONFIRMATION` และ `ResolverCVEStatus.WAITING_FOR_USER_INPUT`.

---

## 10. สิ่งที่ `Step4Analysis` ไม่ทำ

- ไม่ใช้ LLM เพื่อค้นหา/จัดอันดับ/validate module
- ไม่รับ suggestion จาก `guidance_by_cve` กลับเข้า config base
- ไม่เขียน artifact ด้วยตัวเอง
- ไม่สร้าง Attack Form ด้วยตัวเอง
- ไม่รับ `confirmed` จากมนุษย์
- ไม่ execute `check` หรือ exploit
- ไม่ถือว่า HTTP success หรือ MSF text เป็น exploit success

หน้าที่จบที่ “จัดหลักฐาน deterministic ต่อ CVE ให้ครบ และบอกอย่างซื่อสัตย์ว่ายังขาดอะไร”.

---

## 11. แผนที่ source ที่อ่านต่อ

| เรื่อง | Source |
|---|---|
| Step4 contracts | `src/kalama/resolution/models.py` |
| raw state ไป `TargetFacts` และ CVE loop | `src/kalama/resolution/resolver_stage.py` |
| discovery และ ranking | `src/kalama/resolver/core.py` |
| config construction และ validation | `src/kalama/resolver/config.py` |
| config data contracts | `src/kalama/resolver/config_models.py` |
| orchestration, artifact, Knowledge/LLM scheduling | `src/kalama/resolution/orchestrator.py` |
| resolver artifact และ Attack Form projection | `src/kalama/resolution/artifacts.py` |
