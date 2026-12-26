# Language package pilot: 10 เคสใหม่จาก image ที่มีในเครื่อง

ชุดนี้แทนชุด Debian OS-package ที่เพิ่งคัดไว้ และอยู่ **แยก** จาก `research/ROUND-01/pilot-10/`. ทั้ง 10 เคสเป็น Maven/JAR package–CVE pairs จาก `vulhub/struts2:2.3.30`, `vulhub/tomcat:8.5.19` และ `solr:8.11.1` ซึ่งมีอยู่ใน Docker ของเครื่อง. มีผล collection และ profile replay เดิมอยู่แล้ว; replay ล่าสุดตามขอบเขตปัจจุบันอยู่ที่ `recording/current-profile-replay-20261223T212639Z/` และใช้ scan/Bundle เดิมโดยไม่สแกนหรือ collect ซ้ำ

รายงาน Trivy เดิมใช้เพื่อ **คัดเคส** เท่านั้น. `docker image inspect` ยืนยันว่า local ImageID ของทั้งสาม image ตรงกับ `Metadata.ImageID` ในรายงานนั้น. รายการ finding ที่คัด, `PkgPath`, PURL, version, report SHA-256 และ advisory URL อยู่ใน `sources/selection_evidence.json`. การตรงกันนี้ยังไม่ยืนยัน dependency graph, source control, candidate availability, correction, compatibility หรือการใช้งาน JAR ใน runtime

| Case | Local image | Maven component | CVE | Trivy installed version |
|---|---|---|---|---|
| LANG-01 | `vulhub/struts2:2.3.30` | `org.apache.struts:struts2-core` | `CVE-2017-5638` | `2.3.30` |
| LANG-02 | `vulhub/struts2:2.3.30` | `org.apache.struts:struts2-core` | `CVE-2017-12611` | `2.3.30` |
| LANG-03 | `vulhub/struts2:2.3.30` | `org.apache.struts:struts2-core` | `CVE-2019-0230` | `2.3.30` |
| LANG-04 | `vulhub/tomcat:8.5.19` | `org.apache.tomcat:tomcat-catalina` | `CVE-2017-12617` | `8.5.19` |
| LANG-05 | `vulhub/tomcat:8.5.19` | `org.apache.tomcat:tomcat-catalina` | `CVE-2023-46589` | `8.5.19` |
| LANG-06 | `solr:8.11.1` | `org.eclipse.jetty:jetty-server` | `CVE-2024-13009` | `9.4.44.v20210927` |
| LANG-07 | `solr:8.11.1` | `org.apache.commons:commons-text` | `CVE-2022-42889` | `1.6` |
| LANG-08 | `solr:8.11.1` | `org.apache.commons:commons-configuration2` | `CVE-2024-29131` | `2.1.1` |
| LANG-09 | `solr:8.11.1` | `com.jayway.jsonpath:json-path` | `CVE-2023-51074` | `2.4.0` |
| LANG-10 | `solr:8.11.1` | `org.apache.calcite:calcite-core` | `CVE-2022-39135` | `1.27.0` |

## เหตุผลที่เลือก Maven

Pipeline มี `maven-registry-metadata` acquisition (`standalone_evidence_collector/acquisition/maven.py`) และ Composer template `DEPENDENCY_CHANGE` ระบุ ecosystem `maven`/`java` (`standalone_patch_assist/templates/dependency_change.py:47`). VIPER รู้จัก `pom.xml → pkg:maven/` (`research_profiles/viper/decision.py:24-29`); FOB มีเส้นทาง dependency เมื่อมี `source.path` และ PURL/graph (`research_profiles/fixing_outside_the_box/decision.py:114-130`); Ponta ต้องผูก verified correction/compatibility กับ dependency ที่ควบคุมได้ (`research_profiles/ponta/decision.py:85-106`). นี่เป็น **ความสามารถเชิงโค้ด** ไม่ใช่หลักฐานว่าแต่ละเคสจะ `SELECTED`

Struts image มี `pom.xml` ที่ `didn't use/download/struts2-rootfs/usr/src/pom.xml` และประกาศ `org.apache.struts:struts2-core` เวอร์ชัน `2.3.30`; การผูก rootfs file นี้กับ image ใน **run ใหม่** ยังไม่ได้ตรวจ provenance. Tomcat/Solr ที่คัดเป็น JAR ใน binary image; ยังไม่มี manifest/source control ที่ผูกกับ JAR จึงอาจได้ `INSUFFICIENT_EVIDENCE` หรือเส้นทาง `ARTIFACT_REPLACEMENT` หากมี provenance ที่กฎต้องการ. ห้ามเติม `source.path` หรือ dependency graph จากชื่อ JAR

## บันทึกที่เตรียมไว้

- `case_inputs.json`: 10 case IDs, local image IDs, finding ที่เคยสแกน, และสิ่งที่ต้องตรวจต่อ
- `sources/selection_evidence.json`: เฉพาะข้อความ finding ที่คัดจาก Trivy เดิมพร้อม report hash; ไม่ใช่ Bundle ใหม่
- ไฟล์ ledger ที่ root ยังเก็บผล replay รุ่นก่อนและหกโปรไฟล์ไว้เป็นประวัติ; ผล replay ปัจจุบัน 10 × 4 อยู่ใน run directory ด้านบน
- replay ปัจจุบัน: exact Trivy CVE/component/version match และ ImageID ตรง 10/10; Universal prompt READY 10/10; VIPER 10 `INSUFFICIENT_EVIDENCE`; Self-Patch และ FOB `NO_APPLICABLE_REMEDIATION` 10/10
- EvidenceBundle มี CVE/PURL observations แต่ไม่มี verified `finding.affects` relation 10/10; ไม่มี OpenCode, patch attempt หรือ after-scan ใน replay ล่าสุด

## ผล replay ล่าสุด

ดู `recording/current-profile-replay-20261223T212639Z/report.md` สำหรับตาราง 10 × 4, `binding_audit.json` สำหรับการตรวจ CVE/component และ relation, และ `experiment.json`, `matrix.json`, `matrix.csv` สำหรับผลรายโปรไฟล์. Bundle validation ผ่านครบ 10 แต่ Trivy finding/PURL observations ยังไม่เท่ากับ verified Authority relation. ถ้าจะทำขั้นต่อไป ให้เติมหลักฐาน relation/candidate ที่ขาดก่อน; อย่าถือ prompt ของ Universal เป็นหลักฐานว่ามี candidate พร้อม patch

ชุดนี้มีเพียง **3 image environments**; สามเคสแรกใช้ Struts dependency เดียวกันแต่คนละ CVE จึงเป็น 10 คู่ image–CVE ไม่ใช่ 10 สภาพแวดล้อมอิสระ. ความพร้อมของ Maven candidate, manifest binding และ runtime compatibility ยังต้องพิสูจน์; ไม่รับประกันว่าจะสร้าง prompt ได้ทุกเคส

## แหล่งอ้างอิงภายนอกประกอบการคัด

- [Apache Struts CVE-2017-5638 ใน GitHub Advisory](https://github.com/advisories/GHSA-j77q-2qqg-6989)
- URL เฉพาะของแต่ละ finding อยู่ใน `sources/selection_evidence.json`; แหล่งภายนอกไม่พิสูจน์ว่า image นี้มี JAR ที่ใช้งานจริง
