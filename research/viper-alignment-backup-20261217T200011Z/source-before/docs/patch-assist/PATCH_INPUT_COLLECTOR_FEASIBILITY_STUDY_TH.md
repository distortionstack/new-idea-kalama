# Standalone Patch Input Collector

## Feasibility Study และ Implementation Plan

สถานะเอกสาร: ผลการสำรวจแบบ read-only

วันที่สำรวจ: 2026-12-06

ขอบเขต: Source Code, Tests, Fixtures, Existing Artifacts, Lab Notes และ Evidence Guides ของ VIPER/Kalama

ข้อจำกัด: รอบนี้ไม่แก้ source หลัก ไม่ implement Collector ไม่รัน exploit ไม่ทำ patch/package transaction ไม่เปลี่ยน repository configuration และไม่ส่ง credential หรือข้อมูลลับไปยัง external service

---

## 1. Executive Summary

### ข้อสรุป

`Standalone Patch Input Collector` มีความเป็นไปได้สูงสำหรับ MVP ที่จำกัด scope แต่ยังไม่มีเหตุผลเพียงพอที่จะสร้าง Universal Collector สำหรับทุก ecosystem หรือทุก remediation strategy ตั้งแต่รอบแรก

ลำดับความเหมาะสมของ strategy:

1. `PACKAGE_CHANGE` — เหมาะกับ MVP ที่สุด
2. `DEPENDENCY_CHANGE` — ทำได้แบบ evidence-backed และ proposal-only โดยเริ่มจาก Maven
3. `ARTIFACT_REPLACEMENT` — ทำได้บางส่วนเมื่อมี trusted artifact source และ integrity evidence
4. `BASE_IMAGE_CHANGE` — ไม่ควร auto-discover จาก Docker Image เพียงอย่างเดียว

VIPER มีชิ้นส่วนที่นำมาเป็น reference หรือ extract ได้ ได้แก่ image identity, Trivy artifact, PURL normalization, bounded filesystem reader, OS package discovery, registry metadata verification, evidence provenance และ state/artifact persistence แต่ยังไม่มี:

- standalone package
- generic 14-group input assembler
- shared conflict resolver
- dependency graph/lockfile collector
- Dockerfile/build-context collector แบบเต็ม
- trusted base-image replacement provider
- byte-level artifact acquisition/verification pipeline
- contract ที่แยก `prompt_readiness` จาก `execution_readiness` โดยตรง

MVP ภายใน 7–8 วันทำงานเป็นไปได้แบบมีเงื่อนไข หากรองรับเฉพาะ:

- Python package แยกจาก VIPER
- Docker/OCI image identity
- raw Trivy JSON import
- Debian/Ubuntu, Alpine และ RPM-family package evidence ตามที่ provider ปัจจุบันรองรับ
- PURL normalization
- Maven manifest/registry metadata แบบ proposal-only
- immutable raw evidence, missing/conflict states และ 14-group normalized output
- no live patch execution และ no automatic candidate selection

### หลักฐานหลัก

- `ImageIdentity`, `TargetFacts` และ `TrivyArtifact` มีอยู่แล้วที่ `src/kalama/target/models.py:95-210`
- `EvidencePack` มี candidate binding, provenance และ deterministic SHA-256 ที่ `src/kalama/evidence/models.py:59-197`
- `OsPackageProvider` ตรวจ exact fixed version ด้วย non-mutating query ที่ `src/kalama/remediation/discovery/os_package.py:89-314`
- registry provider รองรับ Maven, npm, PyPI และ Cargo พร้อม identity/version metadata verification ที่ `src/kalama/remediation/discovery/registries.py:31-50,213-341,348-628`
- `SourceBuildProvider` เป็น Maven proposal-only และไม่ execute build ที่ `src/kalama/remediation/discovery/source_build.py:45-162`
- ยังไม่มี standalone 14-group assembler หรือ output contract ดังกล่าวใน production code

### ข้อสรุปด้านความปลอดภัยและ evidence

Collector ต้องรวบรวม candidate evidence แต่ไม่เลือก candidate แทน user หรือ LLM ผ่านการกรองที่ไม่มี policy ชัดเจน การมี scanner `FixedVersion`, HTTP 200, checksum match หรือ static compatibility result ไม่ควรถูกแปลงเป็น claim ว่า remediation สำเร็จ

---

## 2. Existing System Findings

### 2.1 Architecture ที่พบ

ระบบปัจจุบันมี pipeline หลักประมาณนี้:

```text
Target/Image
    -> Trivy/Scanner
    -> Prioritization
    -> Resolver
    -> Evidence/Knowledge
    -> Remediation Discovery
    -> Patch Planning
    -> Patch Execution
    -> After Scan / Verification
```

runtime composition อยู่ใน `src/kalama/runtime.py:120-158,322-390` ส่วน state และ artifact lineage อยู่ใน `src/kalama/state/models.py:47-301` และ `src/kalama/state/store.py:248-386`

ระบบมี 160 test files แบ่งเป็น unit 109 และ integration 49 จากการตรวจ inventory แต่ยังไม่มี test suite สำหรับ collector ที่ประกอบข้อมูลครบทั้ง 14 groups โดยตรง

### 2.2 Existing contracts ที่ reuse ได้

| Contract/Module | ความสามารถที่พบ | สถานะต่อ Collector |
|---|---|---|
| `ImageIdentity` | requested reference, image ID, repo digests, platform, canonical identity | Reusable reference |
| `TargetFacts` | container, image, network, environment, command, entrypoint, ports | Reusable reference |
| `TrivyArtifact` | scanner identity, image binding, artifact path, SHA-256 | Reusable reference |
| `NormalizedFinding` | component, PURL, ecosystem, installed/fixed version | Reusable reference |
| `EvidenceItem`/`EvidencePack` | provenance, source authority, snapshot hash, context binding | Strongly reusable concept |
| `EvidenceCollector` | source ordering และ failure isolation | Reusable pattern |
| `DiscoveryEvidence` | fact + provenance category | Reusable concept |
| `DiscoveredCandidate` | classification, version, availability, readiness, evidence | Reusable concept แต่ไม่ควร import ทั้ง package |
| `ResourceRecord`/`VerificationResult` | resource identity, location, checksums, verification dimensions | Reusable concept |
| `RunState`/`ArtifactReference` | artifact lineage, schema, digest, stage status | Reusable pattern |

### 2.3 ความสามารถที่ code มีแต่ต้องไม่ overclaim

- Trivy parser และ fake/in-memory tests แสดงความสามารถด้าน parsing แต่ไม่ยืนยัน scanner/runtime integration จริงทุก environment
- Docker image resolution มีการ inspect และ canonical identity แต่การมี digest ไม่ได้พิสูจน์ source provenance หรือ base-image lineage
- package provider ตรวจ availability ได้ แต่ไม่เท่ากับ transaction closure, installed state หลัง patch หรือ runtime compatibility
- registry verifier ตรวจ metadata identity/version/URL/checksum metadata ได้ แต่ยังไม่ใช่ byte-level content verification
- Maven source-build provider สร้าง proposal ได้ แต่ไม่ execute build และไม่ได้พิสูจน์ build success
- historical run/artifact ช่วยเรื่อง lineage และ evidence replay แต่ไม่ควรถือว่าเป็น proof ของ remediation success ถ้าไม่มี post-patch evidence ครบ

### 2.4 Dependencies

ใน `pyproject.toml:9-24` dependencies หลักคือ `packageurl-python==0.17.6` และ `PyYAML>=6.0`; `pytest` เป็น test optional dependency ส่วน Docker, Trivy, package managers และ registry access เป็น runtime/environment dependencies ที่ไม่ได้ถูกทำให้เป็น Python dependency ทั้งหมด

---

## 3. Provider and Source Mapping สำหรับทั้ง 14 Input Groups

### 3.1 Coverage Matrix

| Input Group | Required Information | Provider | Source | Collection Method | Existing Support | Automation | Complexity | Limitations |
|---|---|---|---|---|---|---|---|---|
| 01 Vulnerability Information | CVE, severity, status, fixed versions, CVSS, references, advisory applicability | Trivy parser, optional Grype parser, vendor/NVD/OSV adapter | Raw Trivy/Grype JSON, vendor advisory, NVD/OSV, previous validated run | Import และ normalize scanner occurrence; external lookup เฉพาะ policy อนุญาต | `PARTIALLY_IMPLEMENTED` — Trivy path มีจริง; Grype parser มีแต่ยังไม่ integrated เป็น generic scanner | `CONDITIONALLY_AUTOMATABLE` | `LOW` | scanner DB freshness และ advisory applicability ต้องแยกจาก finding |
| 02 Component Information | name, PURL, ecosystem, namespace, type, installed version, file path | `NormalizedFinding`, PURL normalizer | Scanner result, package inventory, package DB | Parse occurrence และ normalize PURL | `PARTIALLY_IMPLEMENTED` — `NormalizedFinding` มี fields แต่ไม่มี 14-group assembler | `FULLY_AUTOMATABLE` เมื่อ PURL/identity ครบ; มิฉะนั้น `CONDITIONALLY_AUTOMATABLE` | `LOW` | malformed/missing PURL, package alias, multi-package CVE |
| 03 Environment Information | OS, distro, release, architecture, runtime config, network, user, workdir | Docker inspect, `TargetFacts`, `RepositoryContextResolver` | Docker Engine, container inspect, `/etc/os-release` | Read-only inspect และ bounded filesystem reads | `PARTIALLY_IMPLEMENTED` — target facts ดี แต่ environment contract ยังไม่รวมทุก field | `CONDITIONALLY_AUTOMATABLE` | `LOW`–`MEDIUM` | ต้องเข้าถึง Docker/container; ephemeral runtime state |
| 04 Package Management Information | manager, installed DB, ownership, source config, repository metadata, trust/index state | `OsPackageProvider`, `RepositoryContextResolver`, `TargetFilesystemReader` | dpkg/APT, APK, RPM-family tools, `/var/lib/*`, repo files | bounded reads และ non-mutating availability query | `PARTIALLY_IMPLEMENTED` — apt/apk/RPM-family query มี; repository context ยังไม่ครอบคลุม RPM เต็ม | `CONDITIONALLY_AUTOMATABLE` | `MEDIUM` | EOL repositories, missing indexes, permission, stale metadata |
| 05 Dependency Information | manifest, lockfile, direct/transitive graph, constraints, origin | `SourceBuildProvider`, future manifest/lockfile providers | `pom.xml`, Gradle/npm/pip manifests, lockfiles, source tree | อ่าน local source root และ normalize coordinates | `PARTIALLY_IMPLEMENTED` — Maven manifest coordination บางส่วน; ไม่มี generic graph/lockfile parser | `CONDITIONALLY_AUTOMATABLE` | `HIGH` | Docker image มักไม่มี source/lockfile; transitive graph ต้องใช้ ecosystem tool |
| 06 Artifact Information | artifact URL, version, bytes, checksum, signature, type, identity | `RegistriesProvider`, `RegistryMetadataVerifier`, future byte verifier | Maven/npm/PyPI/Cargo registry, vendor release, local artifact | metadata query, identity binding, optional bounded download | `REUSABLE` สำหรับ metadata verification; byte-level path ยังไม่ครบ | `CONDITIONALLY_AUTOMATABLE` | `MEDIUM`–`HIGH` | checksum metadata ไม่เท่ากับ locally computed bytes; private registry/credentials |
| 07 Build Information | Dockerfile, stages, args, context, build system, reproducibility | `collect_local_manifests`, future Dockerfile/build provider | Dockerfile, build scripts, source repository, CI config | local file discovery และ bounded parsing | `NOT_IMPLEMENTED` สำหรับ full build model; ปัจจุบันตรวจ manifest แบบจำกัด | `CONDITIONALLY_AUTOMATABLE` | `HIGH` | image ไม่รับประกัน Dockerfile/build args/secrets/commit |
| 08 Runtime Information | process, command, env, ports, loaded libs, binary compatibility, reachability | Docker inspect, target runtime provider, `/proc/net` reader | Docker Engine, container filesystem/runtime, optional experiment | inspect, bounded command/read-only probe | `PARTIALLY_IMPLEMENTED` — ports/readiness/facts มี; process tree/loaded libs/reachability ไม่ครบ | `CONDITIONALLY_AUTOMATABLE` | `HIGH` | runtime เปลี่ยนตามเวลา; read failure ต้องเป็น `UNKNOWN` |
| 09 Image Information | digest, layers, tags, labels, OS, platform, base-image hints | `ImageIdentity`, Docker/OCI metadata provider | Docker Engine, OCI manifest/config, image filesystem | inspect/import metadata; layer analysis เป็น future | `PARTIALLY_IMPLEMENTED` | `CONDITIONALLY_AUTOMATABLE` | `MEDIUM` | final image ไม่รับประกัน base lineage หรือ build provenance |
| 10 Remediation Controls | `FIX_STRATEGY`, `COMPONENT_ORIGIN`, `FIX_SOURCE`, `FIX_SELECTION_POLICY` | user/system policy + deterministic derivation + evidence-backed suggestion | user config, system policy, scanner/PURL/package evidence | read policy, derive facts, preserve candidate set | `PARTIALLY_IMPLEMENTED` — planner/discovery แยก readiness และ suggestion แต่ไม่มี standalone controls contract | `MANUAL_INPUT_REQUIRED` สำหรับ policy; facts บางส่วน automate ได้ | `MEDIUM` | ห้าม collector เลือก version/strategy เงียบ ๆ |
| 11 Evidence | raw inputs, provenance, hashes, timestamps, freshness, conflicts, failures | `EvidencePack`, `EvidenceCollector`, `EvidenceCache` | every local/external/imported source | preserve raw, normalize, hash, link references | `REUSABLE` — evidence foundation แข็งแรง | `FULLY_AUTOMATABLE` สำหรับ capture/status; interpretation ไม่เสมอไป | `MEDIUM` | ไม่มี generic conflict resolver ระดับ 14 groups |
| 12 Constraints | hard constraints, preferences, compatibility, network, policy, EOL, no-major-upgrade | planner, config/policy provider, user input | system config, user config, target facts, provider statuses | collect policy แยกจาก evidence และ validate gates | `PARTIALLY_IMPLEMENTED` | `CONDITIONALLY_AUTOMATABLE` | `MEDIUM` | constraint model ยังกระจายหลาย module |
| 13 Supporting Patch Actions | simulation, rebuild proposal, replacement proposal, validation actions | discovery, planner, patch LLM suggestion, later executor | package manager, build manifest, registry, runtime/after scan | collect action evidence; ไม่ execute ใน Collector | `PARTIALLY_IMPLEMENTED` — proposal/planning มี; generic action model ไม่มี | `CONDITIONALLY_AUTOMATABLE` | `HIGH` | action proposal ไม่ใช่ approval หรือ success |
| 14 Output Requirements | normalized prompt fields, missing/conflicting fields, evidence refs, readiness | new `InputAssembler` + schema validator | normalized groups และ evidence store | assemble deterministic output พร้อม status | `NOT_IMPLEMENTED` เป็น standalone contract | `FULLY_AUTOMATABLE` หลัง contracts ถูกกำหนด | `MEDIUM` | ต้องรักษา unknown/missing และแยก prompt/execution readiness |

### 3.2 รายละเอียด Provider/Source ที่สำคัญ

#### Local Sources

- raw Trivy/Grype JSON
- Docker Engine inspect และ OCI metadata
- container filesystem ที่อ่านผ่าน bounded reader
- package database เช่น dpkg/APK
- repository source files และ metadata cache
- local `pom.xml` หรือ source manifest
- Dockerfile/build scripts เมื่อผู้ใช้ส่ง source root
- existing VIPER artifact และ evidence pack

#### External Sources

- Maven, npm, PyPI และ Cargo registry metadata
- vendor advisory/release notes
- NVD/OSV/deps.dev หรือ source ที่ policy อนุญาต
- package repository metadata

External source ต้องผ่าน URL/host allowlist, timeout, output limit, resource identity binding และ freshness policy ก่อนนำเข้าเป็น evidence

#### Internal Sources

- `KnowledgeStore` และ validated lab notes
- `EvidenceCache`
- `RunState` และ `ArtifactReference`
- prior remediation discovery artifacts

prior run ต้องใช้เป็น evidence ที่มี context binding ไม่ใช่เป็นความจริงสากลสำหรับ image/CVE/component อื่น

---

## 4. Existing Component Reusability

### 4.1 ควร extract หรือ port

| Component | คำแนะนำ | เหตุผล | ความเสี่ยง |
|---|---|---|---|
| PURL normalization | extract logic หรือ port พร้อม tests | มี validation และ credential-bearing qualifier rejection ที่ `src/kalama/remediation/discovery/purl.py:58-155` | version semantics และ package identity mismatch |
| Evidence models | extract conceptual contract ก่อน | มี immutable context, hash, source authority ที่ `src/kalama/evidence/models.py:59-197` | schema coupling กับ exploit/remediation purpose |
| Evidence cache | port content-addressed pattern | raw/normalized snapshots และ history มีอยู่ที่ `src/kalama/evidence/cache.py:36-134` | ยังไม่มี generic TTL evaluator |
| Target filesystem reader | reuse pattern | มี bounded path/size/symlink safeguards ที่ `src/kalama/remediation/discovery/target_filesystem.py:14-220` | Docker CLI coupling |
| OS package discovery | port หลัง freeze interface | exact availability และ timeout มี tests | package-manager semantics แตกต่างกัน |
| Registry verifier | port แบบ adapter | identity/version/checksum metadata verification มีอยู่แล้ว | network/security policy และ artifact byte gap |
| `resolver` ทั้ง package | ไม่ควร reuse ตรง | เป็น Metasploit-specific | coupling สูงและ scope ไม่ตรง |
| Runtime orchestration ทั้งชุด | ไม่ควร import | มี side effects และ pipeline assumptions | standalone ไม่อิสระ |

### 4.2 ทางเลือก

| แนวทาง | Development cost | Review cost | Risk | Verdict |
|---|---:|---:|---|---|
| import VIPER package ทั้งหมด | ต่ำในระยะสั้น | สูงภายหลัง | standalone ผูกกับ state/runtime ของ VIPER | ไม่แนะนำ |
| extract shared module | กลาง | สูงครั้งแรก | ต้องรักษา compatibility สอง project | เหมาะเมื่อ contract stable |
| port deterministic logic แล้ว reimplement core | กลาง–สูง | กลาง | duplicate bug/semantic drift | เหมาะกับ MVP standalone |
| implement ใหม่ทั้งหมด | สูง | สูง | ทำซ้ำ validation/provenance ที่พิสูจน์แล้ว | ไม่แนะนำ |

ข้อเสนอคือ standalone contracts + port เฉพาะ deterministic provider logic ที่มี tests แล้ว ไม่สร้าง dependency ตรงกับ `kalama` ทั้ง package

---

## 5. Missing Providers and Capability Gaps

### ต้องมีสำหรับ collector

1. `RawScannerImportProvider`
2. `ImageIdentityProvider`
3. `ComponentNormalizer`
4. `TargetFilesystemProvider` แบบ bounded
5. `PackageStateProvider`
6. `RepositoryMetadataProvider`
7. `ManifestProvider`
8. `ArtifactMetadataProvider`
9. `EvidenceStore` และ cache freshness evaluator
10. `ConflictDetector`
11. `MissingInformationResolver`
12. `InputAssembler`
13. `PromptReadinessEvaluator`
14. `ExecutionReadinessEvaluator`

### ช่องว่างที่ไม่ควรแก้ด้วยการเพิ่ม fallback เดาสุ่ม

- ไม่มี Dockerfile: อย่าเดา build process จาก final image
- ไม่มี trusted image mapping: อย่าเดา `<repo>:<version>` แล้ว pull
- ไม่มี package index: อย่าสรุปว่า version ไม่มีอยู่จริง
- มี checksum metadata แต่ไม่มี bytes: อย่าเรียกว่า content verified
- มี `FixedVersion`: อย่าเรียกว่า installable โดยไม่ผ่าน repository availability
- มี scanner after ไม่พบ CVE: อย่าเรียกว่า runtime/production success โดยไม่มี runtime evidence

### Known discrepancy ระหว่างเอกสารและ code

เอกสาร audit เก่าบางส่วนพูดถึงการเลือก fixed version ตาม branch แต่ code ปัจจุบันปฏิเสธกรณีมีหลาย fixed versions และไม่เดา branch ตาม `src/kalama/remediation/discovery/os_package.py:49-55` และผล audit ที่ `docs/audit/AUDIT_REMEDIATION_DISCOVERY.md:179-184` ควรยึด code ปัจจุบันเป็น ground truth

---

## 6. Feasibility by Fix Strategy

### 6.1 `PACKAGE_CHANGE`

**ความเหมาะสม: HIGH — MVP strategy**

Input ที่จำเป็น:

- 01 Vulnerability
- 02 Component
- 03 Environment
- 04 Package Management
- 09 Image
- 10 Remediation Controls
- 11 Evidence
- 12 Constraints
- 13 Supporting Actions
- 14 Output Requirements

Input เฉพาะบางกรณี:

- 08 Runtime สำหรับ compatibility/validation
- 07 Build ถ้าการ package change เกิดใน build pipeline

Minimum evidence:

1. immutable image identity
2. CVE/package occurrence mapping
3. PURL/package identity หรือ package name ที่เชื่อถือได้
4. installed version และ package ownership
5. repository context/index state
6. exact candidate availability
7. simulation ของทุก candidate ที่เกี่ยวข้อง
8. explicit policy และ human confirmation boundary

ข้อจำกัด: current provider ตรวจ availability เป็นหลัก ไม่ได้พิสูจน์ transaction closure, post-install state หรือ runtime success

### 6.2 `DEPENDENCY_CHANGE`

**ความเหมาะสม: MEDIUM — เริ่มจาก Maven**

จำเป็นต้องมี:

- PURL และ package coordinates
- manifest และ lockfile เมื่อมี
- direct/transitive classification
- dependency constraints
- registry metadata
- build system และ source root
- compatibility policy

Maven `pom.xml` มี path แบบ proposal-only ที่ `src/kalama/remediation/discovery/source_build.py:45-162` แต่ยังไม่มี generic dependency graph และไม่มี Gradle/npm/pip lockfile provider

Evidence ไม่พอเมื่อ:

- image มีเพียง jar/package แต่ไม่มี manifest
- ไม่รู้ direct หรือ transitive dependency
- registry candidate มี metadata แต่ไม่มี build constraints
- target version อยู่นอก compatibility branch โดยไม่มี policy

### 6.3 `ARTIFACT_REPLACEMENT`

**ความเหมาะสม: MEDIUM–LOW**

จำเป็นต้องมี:

- artifact identity และ exact version
- authoritative URL
- published checksum/signature
- locally computed checksum ของ bytes
- installation path/ownership
- runtime/binary compatibility
- post-change validation plan

ปัจจุบัน registry verifier ตรวจ metadata identity/version/URL/checksum ที่ registry ประกาศ แต่ไม่ได้ download และ hash bytes ใน flow เดียวกัน จึงยังไม่ควรเรียกผลว่า `CONTENT_VERIFIED`

ต้องขอ user input เมื่อ artifact source เป็น private, มีหลาย distribution, ต้องเปลี่ยน placement หรือไม่มี trust policy

### 6.4 `BASE_IMAGE_CHANGE`

**ความเหมาะสม: LOW จาก image-only input; MEDIUM เมื่อมี source/build context**

จำเป็นต้องมี:

- image digest และ layer metadata
- base-image provenance/attestation หรือ Dockerfile
- build context และ build args ที่ไม่ลับ
- trusted replacement base
- package impact comparison
- reproducible build evidence
- after scan และ runtime validation

ไม่สามารถรับประกันจาก Docker Image เพียงอย่างเดียวว่า:

- base image เดิมคืออะไร
- image ใหม่มี application behavior เท่าเดิม
- image tag ชี้ไปยัง digest ที่คาด
- build ใช้ source/argument/secret ใด

Collector ควรหยุดเป็น `KNOWLEDGE_REQUIRED` หรือ `MANUAL_INPUT_REQUIRED` แทนการสร้าง replacement image candidate เอง

---

## 7. Remediation Controls Assessment

### 7.1 แหล่งที่มาของ control

| Control | Source of truth | วิธีสร้าง | เก็บแยก field หรือไม่ |
|---|---|---|---|
| `FIX_STRATEGY` | user selection + system policy + deterministic classification | classification เป็น derived; final selection ต้องเป็น user/policy | เก็บแยก |
| `COMPONENT_ORIGIN` | scanner/PURL/package DB/source manifest/image metadata | deterministic เมื่อหลักฐานตรงกัน; `UNKNOWN` เมื่อขัดแย้ง | เก็บแยก |
| `FIX_SOURCE` | registry/package repository/vendor/user-provided mapping | evidence-backed candidate list | เก็บแยก |
| `FIX_SELECTION_POLICY` | user/system policy | validate syntax/allowed values | เก็บแยก |

LLM ใช้ได้ในฐานะ suggestion หรือ explanation แต่ไม่ควรเป็น source of truth สำหรับ control และไม่ควรสร้าง `HUMAN_CONFIRMED` หรือ `VERIFIED`

### 7.2 Preference กับ Hard Constraint

ตัวอย่าง hard constraints:

- ห้าม major-version upgrade
- ต้อง same release branch
- ห้ามใช้ untrusted registry
- ต้องมี exact checksum
- ห้าม network access
- ต้องคง architecture

ตัวอย่าง preferences:

- `MINIMUM_FIXED`
- `LATEST_IN_BRANCH`
- `LATEST_STABLE`
- `MAXIMUM_COMPATIBILITY`
- `MINIMUM_CHANGE`

Collector ต้องส่ง candidate evidence ทั้งหมดที่ผ่าน acquisition/verification พร้อม policy context ไม่กรองเหลือ candidate เดียวโดยไม่มี deterministic rule ที่ประกาศไว้

### 7.3 ความซ้ำซ้อนกับ Evidence

`COMPONENT_ORIGIN` และ `FIX_SOURCE` อาจ derive จาก evidence ได้ แต่ควรเก็บเป็น normalized control field เพิ่ม เพราะ prompt generator และ audit ต้องทราบว่าเป็น:

- observed fact
- derived fact
- user policy
- inferred suggestion

---

## 8. Proposed Standalone Architecture

### 8.1 Architecture ที่เสนอ

```text
CLI / Library API
        |
        v
Acquisition Request
        |
        v
Collection Orchestrator
        |
  +-----+--------+---------+---------+
  | Local        | Runtime | External| Manual  |
  | files        | Docker  | registry| input   |
  +--------------+---------+---------+---------+
        |
        v
Raw Evidence Store (immutable, content-addressed)
        |
        v
Normalization
        |
        v
Deterministic Verification
        |
        +--> Missing Information
        +--> Conflicts
        +--> Evidence References
        |
        v
Input Assembly
        |
        +--> Prompt Readiness
        +--> Execution Readiness
        |
        v
PATCH_PROMPT_INPUT
```

### 8.2 Programming language

แนะนำ Python เพราะ:

- VIPER ปัจจุบันเป็น Python
- มี `packageurl-python` และ `PyYAML` อยู่แล้ว
- เหมาะกับ JSON/YAML, subprocess boundary, filesystem และ test fixtures
- ลดการเพิ่ม dependency ใหม่

ควรทำให้ core ใช้ standard library เป็นหลัก และให้ external registry/Docker/package-manager access อยู่ใน provider adapters

### 8.3 Module boundaries

```text
patch-input-collector/
├── pyproject.toml
├── README.md
├── src/patch_input_collector/
│   ├── contracts/
│   │   ├── requests.py
│   │   ├── evidence.py
│   │   ├── normalized_input.py
│   │   └── status.py
│   ├── orchestration/
│   ├── providers/
│   │   ├── scanner/
│   │   ├── image/
│   │   ├── filesystem/
│   │   ├── package/
│   │   ├── dependency/
│   │   ├── artifact/
│   │   ├── build/
│   │   └── runtime/
│   ├── evidence/
│   ├── normalization/
│   ├── verification/
│   ├── assembly/
│   └── cli.py
└── tests/
    ├── unit/
    ├── fixtures/
    └── contract/
```

### 8.4 Provider interface

```python
class Provider(Protocol):
    def supports(self, request: AcquisitionRequest) -> bool: ...
    def collect(self, request: AcquisitionRequest) -> ProviderResult: ...
```

`ProviderResult` ต้องแยก:

- observed facts
- raw evidence reference
- provider status
- collection failure
- not applicable
- verification dimensions

Provider ห้ามคืน remediation approval และห้ามเขียนทับ human-confirmed values

### 8.5 Orchestration

- สร้าง dependency graph ของ provider ก่อน collection
- run independent local providers แบบ parallel ได้
- run registry provider หลัง PURL normalization
- run package availability หลัง image/filesystem context พร้อม
- ใช้ per-provider timeout และ total deadline
- retry เฉพาะ idempotent read-only network operations
- ไม่ retry parse/schema error แบบ blind
- เก็บ failure เป็น structured result ไม่กลบเป็น empty evidence

### 8.6 Caching และ evidence storage

ใช้ content-addressed raw/normalized snapshots แบบที่ `EvidenceCache` ทำอยู่ใน `src/kalama/evidence/cache.py:36-134` แต่ standalone ต้องเพิ่ม:

- cache key ที่ผูกกับ target identity, request, provider version และ policy version
- source modified time/ETag/Last-Modified เมื่อมี
- explicit freshness decision: fresh, stale, expired, unknown
- no silent stale fallback สำหรับ execution readiness

### 8.7 Integration interface สำหรับ VIPER

MVP ควร integrate ด้วย file/JSON contract ก่อน:

```text
VIPER -> acquisition-request.json
Collector -> patch-prompt-input.json
Collector -> evidence-manifest.json
Collector -> collection-report.json
```

ห้าม integrate ด้วย direct import ของ `kalama` package จนกว่า contracts และ ownership จะ stable

---

## 9. Preliminary Input and Output Contracts

### 9.1 Minimum Input

```text
Target Image
Target Vulnerability
Target Component
Raw Scanner Result
Remediation Preferences
Optional User-provided Information
```

เมื่อมีข้อมูลเพิ่มเติม:

```text
Local Source Root
Dockerfile Path
Runtime Container Identifier
Registry Policy
Network Policy
Collection Deadline
Evidence Cache Policy
```

### 9.2 Output status

แนะนำใช้สถานะดังนี้:

| Status | ความหมาย |
|---|---|
| `VERIFIED` | deterministic verification ผ่านตาม dimension ที่ระบุ |
| `OBSERVED` | พบโดยตรงจาก source แต่ยังไม่ได้ตรวจ consistency ครบ |
| `DERIVED` | คำนวณจาก observed evidence แบบ deterministic |
| `INFERRED` | interpretation ที่มี evidence รองรับ แต่ไม่ใช่ proof |
| `UNKNOWN` | มีข้อมูลไม่พอที่จะสรุป |
| `NOT_COLLECTED` | provider ไม่ได้ถูกเรียกหรือถูกปิดด้วย policy |
| `NOT_APPLICABLE` | ไม่เกี่ยวกับ target/strategy นี้ |
| `COLLECTION_FAILED` | provider เริ่มทำงานแต่ล้มเหลว |
| `CONFLICTING` | evidence หลายแหล่งขัดแย้งกัน |

ไม่ควรใช้ `INFERRED` เป็น execution gate โดยตรง

### 9.3 Output structure เบื้องต้น

```text
collector_run
├── schema
├── request
├── target_identity
├── groups
│   ├── vulnerability
│   ├── component
│   ├── environment
│   ├── package_management
│   ├── dependency
│   ├── artifact
│   ├── build
│   ├── runtime
│   ├── image
│   ├── remediation_controls
│   ├── evidence
│   ├── constraints
│   ├── supporting_actions
│   └── output_requirements
├── missing_information
├── conflicts
├── evidence_references
├── prompt_readiness
└── execution_readiness
```

ยังไม่ควร freeze ทุก field เป็น required จนกว่าจะมี fixture ครบทั้งสี่ strategy และหลาย availability/failure cases

### 9.4 Prompt readiness กับ execution readiness

`prompt_readiness` หมายถึงข้อมูลเพียงพอที่จะสร้าง prompt ที่ซื่อสัตย์และแสดง unknowns ได้

`execution_readiness` หมายถึงมีหลักฐานเพียงพอสำหรับการนำ remediation ไปดำเนินการตาม policy และ human approval

สองสถานะนี้ต้องแยกกัน เพราะ prompt ที่มีประโยชน์อาจสร้างได้แม้ execution evidence ยังไม่พอ

---

## 10. Evidence Integrity and Verification Design

### 10.1 Deterministic checks

- image digest/image ID binding
- container-to-image binding
- raw scanner JSON schema
- raw artifact SHA-256
- CVE/package/PURL mapping
- installed package record
- file ownership
- package database snapshot hash
- repository configuration snapshot
- candidate URL/identity/version binding
- published checksum metadata parsing
- locally computed checksum เมื่อมี artifact bytes
- provider timeout/status/error
- evidence context digest
- cache record identity และ policy version

### 10.2 ต้องใช้ interpretation หรือ experiment

- vendor advisory applicability
- dependency compatibility
- runtime/binary compatibility
- behavior equivalence หลัง artifact/base image replacement
- production readiness
- whether a package change is operationally safe
- whether a scanner result represents exploitability in target runtime

### 10.3 Evidence ก่อน Patch กับหลัง Patch

**ก่อน Patch** ควรเก็บ:

- immutable image identity
- baseline scanner artifact
- component/package mapping
- installed state/ownership
- repository/source metadata
- candidate availability
- simulation result
- build/source/artifact evidence
- constraints and policy

**หลัง Patch หรือ Runtime Experiment** ต้องเก็บแยก:

- patched image identity
- patch action result
- installed package/artifact state หลัง change
- after-scan artifact
- runtime startup/health/compatibility
- re-exploit or application oracle เมื่ออยู่ใน scope ที่ได้รับอนุญาต

`NOT_FOUND` ใน after scanner ไม่ควรใช้เดี่ยว ๆ เป็น empirical success; ต้องพิจารณา target identity, scan integrity, runtime และ oracle ร่วมกัน

### 10.4 ข้อค้นพบจาก Evidence Guides และ lab artifacts

เอกสาร package remediation ระบุให้:

- ใช้ container ID และตรวจ `.Image` ให้ตรง immutable image
- reuse raw Trivy และเก็บ scanner/DB/report identity
- แยก scanner fixed threshold, repository availability, transaction, installed state, runtime pass และ approval
- ไม่ refresh repository state ระหว่าง capture ที่ต้องรักษา snapshot
- เก็บ failed simulation ด้วย

หลักการนี้อยู่ใน `Kalama-OS-Package-Remediation-Evidence-Guide-CVE-2018-0732.md:48-65,140-173,253-290,337-377`

Positive evidence guide ยืนยันว่าการมี exact candidate และ simulation ยังไม่เท่ากับ install/runtime/after-scan proof ใน `Kalama-OS-Package-Positive-Evidence-Guide-CVE-2023-4911.md:239-309`

Historical artifacts ให้ผลสนับสนุนแบบจำกัด:

- Maven/Struts rebuild เคยผ่าน isolated experiment แต่ production executor ยังไม่รองรับ REBUILD
- package evidence บางชุดยืนยัน exact candidate/simulation แต่ยังขาด post-install/runtime proof
- Log4j evidence มี artifact integrity และ replacement coverage แต่ vendor support/full regression ยัง `UNKNOWN`
- resource discovery benchmark ยังไม่มี provider เดียวที่ผ่านครบทุก resource/integrity dimension

อ้างอิง `research/remediation_experiment/README.md:9-32,100-136`, `log4j-evidence-pack-v2/README.md:274-319` และ `research/resource-discovery-benchmark/comparison.md:5-18`

### 10.5 Conflict และ collection failure

ปัจจุบันมี conflict flag ใน execution/oracle บางส่วน แต่ไม่มี generic conflict resolver ระดับ `EvidencePack` ตาม `src/kalama/execution/models.py:167-178` และ `src/kalama/remediation/models.py:46-56`

standalone collector ควรทำให้ conflict เป็น first-class result:

```text
source A: installed_version = X
source B: installed_version = Y
=> CONFLICTING
=> no automatic candidate selection
=> request additional evidence or user input
```

ห้ามเปลี่ยน `COLLECTION_FAILED` เป็น `UNKNOWN` โดยไม่เก็บ provider error และห้ามเปลี่ยน `UNKNOWN` เป็น `NOT_FOUND`

---

## 11. Implementation Complexity Assessment

### 11.1 Module/provider assessment

| Module/Provider | Implementation | Testing | Review | Latency/API/Storage | Main risks |
|---|---:|---:|---:|---|---|
| Shared contracts/status | MEDIUM | MEDIUM | HIGH | local, negligible | schema drift และ ambiguous status |
| Raw evidence store | MEDIUM | MEDIUM | HIGH | local writes proportional to artifacts | overwrite, hash collision, leakage |
| Trivy importer | LOW | LOW | MEDIUM | local, no API | schema variation, wrong image binding |
| Image/OCI identity | LOW–MEDIUM | MEDIUM | HIGH | Docker call, low latency | tag/digest mismatch |
| Filesystem/package context | MEDIUM | MEDIUM | HIGH | Docker copy/read, bounded storage | symlink/path/permission, EOL state |
| OS package availability | MEDIUM | HIGH | HIGH | subprocess per package, no mutation | false availability, timeout, multiple packages |
| Registry metadata | MEDIUM–HIGH | HIGH | HIGH | 1–N HTTPS requests per candidate | SSRF, redirects, stale/partial metadata |
| Artifact byte verifier | HIGH | HIGH | HIGH | download size variable | integrity/credential/resource risk |
| Maven manifest provider | MEDIUM | MEDIUM | HIGH | local read + optional registry | no complete graph/lockfile |
| Generic dependency graph | VERY_HIGH | VERY_HIGH | HIGH | ecosystem tool/network | resolution explosion and semantics |
| Dockerfile/build provider | HIGH | HIGH | HIGH | local parse; no network needed | secrets/build context ambiguity |
| Runtime provider | HIGH | HIGH | HIGH | Docker exec/read, variable | state changes, compatibility overclaim |
| Conflict/freshness evaluator | MEDIUM | HIGH | HIGH | local | policy ambiguity |
| 14-group assembler | MEDIUM | HIGH | HIGH | local | missing/unknown conflation |
| VIPER file integration | MEDIUM–HIGH | HIGH | HIGH | local artifacts | ownership/schema compatibility |

### 11.2 Recommended dependencies

MVP ควรใช้:

- Python standard library
- `packageurl-python` สำหรับ PURL
- `PyYAML` เฉพาะถ้ารับ YAML input
- test framework ที่ project ใช้อยู่

ยังไม่ควรเพิ่ม dependency สำหรับ generic package manager, graph resolver หรือ artifact system จนกว่าจะมี ecosystem-specific acceptance criteria

---

## 12. Time, Token and Resource Estimation

### 12.1 Assumptions

ประมาณการนี้ไม่ใช่ผลจาก benchmark และไม่ควรตีความเป็น commitment โดยสมมติว่า:

- engineer/agent 1 ชุด
- Python standalone project
- ใช้ fixture/replay เป็นหลัก
- ไม่ทำ live scan, exploit, package transaction หรือ production integration
- รองรับ Trivy + Docker/OCI + OS package และ Maven แบบจำกัด
- มี human review สำหรับ contract/evidence/security-sensitive code

Token estimate เป็นช่วงประมาณการจากขนาดงาน ไม่ใช่ token usage ที่วัดจริง เพราะรอบนี้เป็น feasibility study และไม่มี implementation run

### 12.2 Scenario estimates

| Scenario | Development | Testing | Independent review | รวมเวลา | Agent tokens โดยประมาณ | Runtime LLM tokens |
|---|---:|---:|---:|---:|---:|---:|
| Optimistic | 4–5 วัน | 1 วัน | 0.5 วัน | 5.5–6.5 วัน | 80k–140k | 0 ใน core; 5k–20k ถ้าใช้สรุปผล |
| Expected | 6 วัน | 1.5–2 วัน | 1 วัน | 8.5–9 วัน | 140k–260k | 0 ใน core; 20k–60k optional |
| Pessimistic | 8–10 วัน | 2–3 วัน | 1–2 วัน | 11–15 วัน | 260k–500k+ | 60k+ หากเพิ่ม graph/LLM orchestration |

ไม่มีข้อมูลเพียงพอที่จะประมาณ runtime LLM tokens ได้อย่างแม่นยำ เพราะ collector core ไม่ควรต้องใช้ LLM และ input size/จำนวน candidate ยังไม่ถูก freeze วิธีวัดที่เหมาะสมคือทำ spike 1 CVE/1 image/1 strategy แล้วบันทึก:

- raw input bytes
- normalized input bytes
- provider count และ latency
- candidate count
- prompt tokens ต่อ group
- retry/cache hit rate
- evidence storage bytes

### 12.3 Cost แยกตามประเภท

| Cost | Expected assessment |
|---|---|
| Development Cost | กลางสำหรับ MVP; สูงเมื่อเพิ่ม generic ecosystems |
| Testing Cost | สูงกว่าการเขียน provider เพราะต้องทำ negative/conflict/freshness fixtures |
| Independent Review Cost | สูงสำหรับ contracts, evidence, registry และ orchestration |
| Runtime Collection Cost | ต่ำสำหรับ local import; กลางสำหรับ Docker/registry; สูงขึ้นตาม artifact download |
| LLM Inference Cost | ควรเป็นศูนย์ใน deterministic core; optional สำหรับ suggestion/summarization |
| Maintenance Cost | กลางสำหรับ 3 OS package families + 4 registries; สูงถ้าเพิ่มทุก ecosystem |

### 12.4 MVP 7–8 วัน

เป็นไปได้เฉพาะเมื่อเลื่อนออกไปก่อน:

- generic dependency graph และ lockfile support
- generic Gradle/npm/pip source build
- artifact byte download/verification ทุก ecosystem
- base-image replacement
- full Dockerfile/build provenance
- runtime loaded-library/binary compatibility
- LLM orchestration
- VIPER direct integration

ถ้าไม่ลด scope ตามนี้ คาดว่า expected effort จะเกิน 8 วันทำงาน

---

## 13. Sub-agent and Open-weight Model Evaluation

### 13.1 Sub-agents ที่ใช้จริงในรอบนี้

ใช้ Sub-agents แบบ parallel read-only จำนวน 6 ชุด:

| Agent | Scope | ผลที่ใช้ในรายงาน |
|---|---|---|
| A | Existing codebase, architecture, reusability | reuse/gap/dependency findings |
| B | Scanner, image, filesystem, runtime; Groups 01,02,03,08,09 | scanner/image/runtime matrix |
| C | Package/repository/remediation controls; Groups 04,10,13 | package availability/policy gates |
| D | Dependency/artifact; Groups 05,06 | PURL/registry/manifest/artifact limits |
| E | Build/evidence/constraints/output; Groups 07,11,12,14 | evidence/cache/status/output gaps |
| F | Lab notes, validated runs, remediation/resource-discovery artifacts | empirical support and discrepancies |

ทุก agent ถูกกำหนดให้ห้ามแก้ไฟล์ ห้าม scan/exploit/package transaction และห้าม external calls ที่อยู่นอกขอบเขต การตรวจสอบผลทำโดย primary agent เทียบกับ source/test/artifact ที่อ้างถึงก่อนนำมาใส่รายงาน

### 13.2 งานที่เหมาะกับ Open-weight Models

| Task | เหมาะสม | เงื่อนไข |
|---|---|---|
| Provider implementation แบบมี contract ชัด | ปานกลาง–สูง | frozen interface, fixture tests, no security-sensitive boundary |
| Metadata parsing | สูง | schema และ negative cases ชัด |
| Normalization | สูง | deterministic rules และ golden fixtures |
| Test fixture creation | สูง | reviewer ตรวจ provenance และ edge cases |
| Unit testing | สูง | ไม่ให้ model เปลี่ยน acceptance semantics |
| Documentation | สูง | ต้องอ้าง source line และไม่สร้าง capability ใหม่ |
| External API adapter | ปานกลาง | allowlist/timeout/output limits ต้องกำหนดก่อน |
| Error handling | ปานกลาง | ห้าม catch broad error หรือกลบ evidence failure |
| Architecture design | ต่ำ–ปานกลาง | ใช้ Large Model และ independent review |
| Shared contracts | ต่ำ | ผลกระทบข้ามทุก provider |
| Evidence verification | ต่ำ | security/evidence integrity สูง |
| Complex dependency resolution | ต่ำ | ecosystem semantics และ false confidence สูง |
| Independent audit | ต่ำ | ควรใช้ model ที่มี context และ reviewer แยก |

### 13.3 Parallelization trade-off

การแบ่ง provider audit แบบครั้งนี้ลดเวลารอได้จริงเพราะ scopes แยกกัน แต่เพิ่ม:

- token จาก context ซ้ำ
- coordination cost
- risk ของ terminology/status ไม่ตรงกัน
- review cost ตอนรวมผล

รูปแบบที่เหมาะสมคือ parallelize discovery/fixture tasks หลัง shared contracts ถูกกำหนด ส่วน contracts, evidence semantics, orchestration และ final audit ควรมี owner เดียวและ independent review

---

## 14. Implementation Plan

### Phase 0 — Feasibility and Architecture Approval

- **Objective:** ยืนยัน scope, contracts, evidence semantics และ safety boundaries
- **Tasks:** review รายงาน, เลือก ecosystem, ระบุ non-goals, freeze decision record
- **Deliverables:** architecture note, risk register, MVP acceptance criteria
- **Dependencies:** รายงานฉบับนี้
- **Recommended Model:** Large Model + human reviewer
- **Estimated Time:** 0.5–1 วัน
- **Estimated Tokens:** 15k–30k
- **Acceptance Criteria:** 14 groups มี owner/source/status semantics; ไม่มี technical gate ที่ agent อนุมัติเอง
- **Testing:** contract examples และ negative cases แบบเอกสาร
- **Independent Review:** required
- **Blocking Conditions:** unresolved status semantics, unsafe provider boundary, missing owner
- **Technical Gate:** ยังไม่เริ่ม implementation จนกว่าจะมี architecture approval จากผู้มีอำนาจ

### Phase 1 — Shared Contracts and Collector Core

- **Objective:** สร้าง standalone request/result/evidence/status contracts
- **Tasks:** request model, provider protocol, result status, raw evidence manifest, deterministic serialization
- **Deliverables:** contracts, validation, minimal CLI/library skeleton
- **Dependencies:** Phase 0
- **Recommended Model:** Large Model สำหรับ contracts; Open-weight ทำ fixtures ได้
- **Estimated Time:** 1–1.5 วัน
- **Estimated Tokens:** 25k–50k
- **Acceptance Criteria:** serialize/replay ได้, unknown/missing/failure/conflict แยกได้, no secrets
- **Testing:** unit + contract fixtures
- **Independent Review:** required
- **Blocking Conditions:** schema ต้องกำหนด policy/evidence แยกกันไม่ได้
- **Technical Gate:** contract version และ compatibility rule ต้องถูก review

### Phase 2 — Existing Provider Reuse

- **Objective:** port deterministic logic ที่พิสูจน์แล้ว
- **Tasks:** PURL, image identity, Trivy import, bounded filesystem, evidence hash/cache pattern
- **Deliverables:** local providers พร้อม provenance
- **Dependencies:** Phase 1
- **Recommended Model:** Medium/Open-weight สำหรับ mechanical port; Large review security boundaries
- **Estimated Time:** 1–1.5 วัน
- **Estimated Tokens:** 25k–55k
- **Acceptance Criteria:** fixtures เดิม replay ได้; malformed/credential-bearing PURL reject; image binding mismatch reject
- **Testing:** parser, integrity, path/symlink/resource limits
- **Independent Review:** security-sensitive parts required
- **Blocking Conditions:** provider ไม่มี immutable identity หรือ raw evidence reference
- **Technical Gate:** ห้ามอ้าง `VERIFIED` จาก parser-only result

### Phase 3 — Essential Provider Implementation

- **Objective:** รองรับ `PACKAGE_CHANGE` และ Maven metadata แบบจำกัด
- **Tasks:** OS package context/availability, repository metadata, Maven manifest/registry provider, candidate evidence list
- **Deliverables:** provider results พร้อม availability, timeout, failure และ provenance
- **Dependencies:** Phase 2
- **Recommended Model:** Large Model สำหรับ package/registry; Open-weight สำหรับ parsers ที่มี fixtures
- **Estimated Time:** 1.5–2 วัน
- **Estimated Tokens:** 35k–75k
- **Acceptance Criteria:** exact version availability แยกจาก scanner fixed version; no mutation; no tag guessing
- **Testing:** apt/apk/RPM synthetic cases, missing repo, timeout, multiple packages, registry mismatch
- **Independent Review:** required
- **Blocking Conditions:** provider สร้าง executable candidate โดยไม่มี evidence หรือ human boundary
- **Technical Gate:** ทุก candidate ต้องมี source/evidence/status ครบ

### Phase 4 — Evidence Normalization and Verification

- **Objective:** รวม raw evidence เป็น normalized group facts โดยรักษา lineage
- **Tasks:** evidence references, conflict detection, freshness, source priority, before/after labels
- **Deliverables:** normalized evidence model, conflict/missing report
- **Dependencies:** Phase 1–3
- **Recommended Model:** Large Model + independent audit
- **Estimated Time:** 1–1.5 วัน
- **Estimated Tokens:** 30k–65k
- **Acceptance Criteria:** conflict ไม่ถูกกลบ, collection failure ไม่กลายเป็น not-found, stale evidence ติดสถานะ
- **Testing:** conflicting versions, stale cache, provider unavailable, mismatched image
- **Independent Review:** mandatory
- **Blocking Conditions:** evidence precedence ไม่ deterministic
- **Technical Gate:** ห้าม assemble prompt ถ้า provenance/context binding เสีย

### Phase 5 — Input Assembly

- **Objective:** สร้าง `PATCH_PROMPT_INPUT` ครบ 14 groups โดยไม่บังคับข้อมูลที่ไม่เกี่ยวข้อง
- **Tasks:** group assembler, status mapping, policy/evidence separation, prompt readiness, execution readiness
- **Deliverables:** JSON output, schema documentation, CLI report
- **Dependencies:** Phase 4
- **Recommended Model:** Large Model สำหรับ semantics; Open-weight ทำ mapping tests ได้
- **Estimated Time:** 1 วัน
- **Estimated Tokens:** 20k–45k
- **Acceptance Criteria:** ทุก group มี state; unknown/missing/not-applicable แยกได้; confirmed values ไม่ถูก overwrite
- **Testing:** one fixture ต่อ strategy และ incomplete-input fixtures
- **Independent Review:** required
- **Blocking Conditions:** prompt readiness ถูกใช้แทน execution readiness
- **Technical Gate:** output contract ต้องรองรับ future fields โดยไม่ freeze ทุก field required

### Phase 6 — Cross-strategy Testing

- **Objective:** พิสูจน์ behavior ของสี่ strategy แบบ evidence-bounded
- **Tasks:** package, dependency, artifact, base-image fixtures; negative/conflict/stale cases; resource limits
- **Deliverables:** replay suite, coverage report, known-limitations report
- **Dependencies:** Phase 5
- **Recommended Model:** Large Model สำหรับ test design/review; Open-weight สำหรับ fixture generation
- **Estimated Time:** 1–2 วัน
- **Estimated Tokens:** 35k–80k
- **Acceptance Criteria:** ไม่มี claim success จาก pre-patch evidence; unsupported strategies หยุดอย่างถูกต้อง
- **Testing:** offline replay เป็นหลัก; live checks ต้องเป็น proposed experiment แยกและได้รับอนุญาต
- **Independent Review:** mandatory
- **Blocking Conditions:** candidate selection หรือ readiness ไม่ deterministic
- **Technical Gate:** MVP gate เฉพาะ package/Maven proposal; อื่นต้องแสดง limitation

### Phase 7 — VIPER Integration

- **Objective:** เชื่อมผ่าน versioned file/API contract
- **Tasks:** import/export adapter, artifact lineage mapping, compatibility tests, rollback plan
- **Deliverables:** integration adapter และ migration notes
- **Dependencies:** Phase 6 และ explicit architecture approval
- **Recommended Model:** Large Model + human review
- **Estimated Time:** แยก milestone; ไม่รวมใน 7–8 วัน MVP
- **Estimated Tokens:** 40k–100k+
- **Acceptance Criteria:** existing VIPER flows ไม่ถูกเปลี่ยน behavior โดยไม่ได้รับอนุญาต; confirmed fields ไม่ถูก overwrite
- **Testing:** contract replay, integration tests, regression tests
- **Independent Review:** mandatory
- **Blocking Conditions:** direct package coupling, schema mismatch, unclear ownership
- **Technical Gate:** ต้องมี explicit approval ก่อนแก้โปรเจกต์หลัก

---

## 15. MVP Scope Classification

### `MUST_HAVE_FOR_MVP`

- standalone Python package
- acquisition request
- immutable raw evidence store
- Trivy JSON import
- Docker/OCI image identity
- PURL/component normalization
- OS package evidence สำหรับ Debian/Ubuntu, Alpine และ RPM-family ตาม capability จริง
- repository/availability status
- missing/conflict/failure states
- 14-group output assembly
- prompt/execution readiness แยกกัน
- offline fixture replay tests

### `SHOULD_HAVE`

- Maven `pom.xml` provider
- registry metadata verifier สำหรับ Maven/npm/PyPI/Cargo
- checksum metadata representation
- Dockerfile presence/limited metadata
- cache freshness metadata
- bounded parallel collection
- VIPER evidence import แบบ file contract

### `FUTURE_EXTENSION`

- Gradle/npm/pip dependency graph
- lockfile-aware resolution
- artifact byte download and local hash verification
- trusted base-image lineage/attestation
- runtime process/library compatibility
- source-build experiment orchestration
- full VIPER integration

### `OUT_OF_SCOPE`

- exploit execution
- patch/package transaction
- production deployment
- automatic repository migration
- automatic image replacement guessing
- automatic source build execution
- LLM as remediation authority

---

## 16. Proposed Experiments สำหรับรอบถัดไป

การทดลองต่อไปนี้จำเป็นต่อการลด uncertainty แต่ไม่ได้ดำเนินการในรอบนี้:

1. Offline replay ของ Trivy + image identity + Debian package evidence หนึ่ง case
2. Offline replay ของ Alpine และ RPM-family failure/availability cases
3. Maven manifest + registry metadata fixture ที่มี direct/transitive ambiguity
4. Artifact metadata กับ locally computed bytes ใน sandbox ที่ไม่มี credential
5. Conflicting source fixture เพื่อวัด conflict resolver
6. stale cache/freshness fixture
7. image-only case ที่ไม่มี Dockerfile เพื่อยืนยัน `MANUAL_INPUT_REQUIRED`
8. measurement spike เพื่อวัด token, latency, request count และ storage จริง

ห้ามเปลี่ยน environment, run live transaction หรือส่งข้อมูลภายนอกจนกว่าจะมี authorization สำหรับ experiment แต่ละรายการ

---

## 17. Final Finding, Verification และ Unknowns

### Finding

VIPER มี deterministic building blocks เพียงพอสำหรับ standalone MVP ที่เน้น evidence collection และ `PACKAGE_CHANGE` แต่ยังไม่มี architecture หรือ contract ที่รองรับ Collector ครบ 14 groups โดยตรง

### Change

สร้างเอกสาร feasibility และ implementation plan นี้เท่านั้น ไม่แก้ source code, tests, fixtures, config หรือ existing artifacts

### Verification

- อ่าน Task Specification ครบทั้ง 15 sections
- ตรวจ source/provider/test/artifact inventory
- ใช้ Sub-agents แบบ parallel read-only 6 ชุด และตรวจผลอ้างอิงกับ repository
- ไม่รัน exploit, scan, patch, package transaction หรือ external credential flow
- ไม่อ้างผล test ใหม่ที่ primary agent ไม่ได้รันในรอบนี้
- ตรวจสถานะ repository ก่อนเขียน พบ untracked artifacts เดิมจำนวนมากและสงวนไว้ทั้งหมด

### Blocked/Unknown

- token/runtime cost ที่แม่นยำต้องวัดจาก prototype
- live registry/package availability ไม่ได้พิสูจน์ในรอบนี้
- artifact byte-level integrity ยังไม่ใช่ capability ของ current registry verifier
- base-image lineage และ runtime compatibility จาก Docker Image อย่างเดียวไม่รับประกัน
- architecture/technical gate ยังเป็นข้อเสนอ ไม่ใช่ approval

### Ponytail boundary

ข้ามการ implement, การเพิ่ม Universal Provider, การรองรับทุก ecosystem, live experiment และ VIPER integration เพราะไม่จำเป็นต่อ feasibility report รอบนี้ ความเสี่ยงหลักคือผลส่วนใหญ่เป็น static inspection/replay evidence และบาง capability จะเปลี่ยนได้เมื่อ runtime/provider configuration แตกต่างจาก code ปัจจุบัน
