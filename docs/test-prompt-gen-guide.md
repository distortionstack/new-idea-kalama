# คู่มือทดลอง VIPER Patch Assist

คู่มือทำซ้ำ LIVE-DEMO-02 ตั้งแต่เปิด Container เป้าหมาย สแกนช่องโหว่ รวบรวมหลักฐาน จนถึงสร้าง `final_prompt.txt` โดยใช้ระบบเดิมและไม่แก้ Implementation ระหว่างทดลอง

ตัวอย่างใช้ `vulhub/solr:8.11.0`, CVE-2016-7543 ของ `bash` และ Strategy `PACKAGE_CHANGE` ตามผลทดลองเดิม ไม่สุ่ม Image ใหม่ในคู่มือนี้

## 0. เตรียมสภาพแวดล้อม

ต้องมี Docker ที่เข้าถึง Daemon ได้, Image สำหรับ Lab, Workbench ที่กำลังทำงานพร้อม Trivy และฐานข้อมูลที่ cache ไว้ รวมถึง Python virtual environment ของ Project

รันทุกขั้นตอนใน Terminal เดียวกันเพื่อให้ตัวแปรยังอยู่

```bash
cd /home/distorion/kalama-labs-area/new-idea-kalama

export OUT="$PWD/standalone_patch_assist/artifacts/manual-demo-01"
export IMAGE="vulhub/solr:8.11.0"
export VICTIM="patch-assist-manual-01"
export WORKBENCH="kalama-workbench-modern"
export CVE="CVE-2016-7543"
export PACKAGE="bash"

mkdir -p "$OUT"
```

ตรวจสอบ Docker และ Trivy

```bash
docker ps -a
docker image inspect "$IMAGE" --format '{{.Id}}'
docker exec "$WORKBENCH" trivy --version
```

หากชื่อ Workbench ต่างจากตัวอย่าง ให้แก้ตัวแปร `WORKBENCH` ให้ตรงกับเครื่อง ก่อนเริ่มรอบถัดไปให้ใช้ชื่อ Container และไดเรกทอรีผลลัพธ์ใหม่เพื่อไม่ทับหลักฐานเดิม

## 1. เปิด Container เป้าหมาย

```bash
docker run -d \
  --network none \
  --name "$VICTIM" \
  "$IMAGE"
```

ตรวจสอบสถานะ

```bash
docker inspect --format '{{.State.Status}} {{.HostConfig.NetworkMode}} {{json .NetworkSettings.Ports}}' "$VICTIM"
```

ควรได้สถานะ `running` และ Network Mode เป็น `none` โดยไม่มี Published Ports ใช้เฉพาะ Image ใน Lab ที่ได้รับอนุญาต

## 2. สแกน Image ด้วย Trivy

Trivy อยู่ใน Container `kalama-workbench-modern` จึงเรียกผ่าน `docker exec`

```bash
docker exec "$WORKBENCH" trivy image \
  --skip-db-update \
  --skip-java-db-update \
  --offline-scan \
  --disable-telemetry \
  --skip-version-check \
  --scanners vuln \
  --format json \
  "$IMAGE" > "$OUT/trivy_report.json"
```

ตรวจว่า command สำเร็จและไฟล์มีข้อมูลก่อนดำเนินการต่อ

```bash
ls -lh "$OUT/trivy_report.json"
```

**ผลลัพธ์:** `trivy_report.json` เป็นผลสแกน Image รอบนี้ โดยใช้ฐานข้อมูลช่องโหว่ที่ cache ไว้ ไม่ใช่การดาวน์โหลดฐานข้อมูลใหม่

## 3. ดึงหลักฐานเพิ่มเติมจาก Container

สำหรับ Debian และ `PACKAGE_CHANGE` ให้คัดลอกฐานข้อมูล dpkg ออกมาเพื่อให้ Collector อ่านข้อมูล Package ที่ติดตั้งอยู่

```bash
mkdir -p "$OUT/rootfs/var/lib/dpkg"

docker cp \
  "$VICTIM:/var/lib/dpkg/status" \
  "$OUT/rootfs/var/lib/dpkg/status"
```

**ผลลัพธ์:** `rootfs/var/lib/dpkg/status` เป็นสำเนาหลักฐานจาก Container ไม่ใช่ Root Filesystem ทั้งหมด และไม่ได้แก้ไข Package ใน Container

## 4. เตรียม Input สำหรับ Evidence Collector

คำสั่งนี้อ่าน Trivy Report แล้วสร้างไฟล์ JSON สำหรับช่องโหว่ที่เลือก ข้อมูล Image, Collection Policy และ Remediation Controls

```bash
./.venv/bin/python - <<'PY'
import json
import os
from pathlib import Path

p = Path(os.environ["OUT"]).resolve()
cve = os.environ["CVE"]
package = os.environ["PACKAGE"]

d = json.loads((p / "trivy_report.json").read_text())
m = d["Metadata"]

f = next(
    v
    for r in d["Results"]
    for v in (r.get("Vulnerabilities") or [])
    if v["VulnerabilityID"] == cve
    and v["PkgName"] == package
)

data = {
    "selected_finding.json": f,
    "image_identity.json": {
        "identity_kind": "image",
        "reference": d["ArtifactName"],
        "image_id": m["ImageID"],
        "trivy_artifact_id": d["ArtifactID"],
        "architecture": m["ImageConfig"]["architecture"],
        "os": m["OS"]
    },
    "collection_policy.json": {
        "automatic_acquisition": True,
        "read_only": True,
        "acquisition": {
            "enabled": True,
            "package_rootfs": str(p / "rootfs")
        }
    },
    "controls.json": {
        "fix_strategy": "PACKAGE_CHANGE",
        "component_origin": "OS_PACKAGE",
        "fix_source": "PACKAGE_REPOSITORY",
        "fix_selection_policy": "MINIMUM_FIXED"
    }
}

for name, content in data.items():
    (p / name).write_text(json.dumps(content, indent=2) + "\n")
    print("Created:", name)

print("CVE:", f["VulnerabilityID"])
print("Package:", f["PkgName"])
print("Installed:", f["InstalledVersion"])
print("Fixed:", f["FixedVersion"])
PY
```

หากพบ `StopIteration` แสดงว่าไม่พบคู่ CVE และ Package ที่ระบุใน Report ให้ตรวจผลสแกนก่อน ไม่สร้างข้อมูลแทนผลสแกนจริง

| ไฟล์ | หน้าที่ |
|---|---|
| `selected_finding.json` | บันทึกช่องโหว่ที่เลือกสำหรับอ้างอิง |
| `image_identity.json` | ข้อมูลระบุตัวตนของ Image |
| `collection_policy.json` | กำหนดแหล่งและวิธีรวบรวมหลักฐาน |
| `controls.json` | กำหนดเงื่อนไขการแก้ไขสำหรับ Prompt Generator |

## 5. รวบรวมและตรวจสอบ EvidenceBundle

เริ่มเรียกใช้ระบบที่พัฒนาขึ้นเองผ่าน CLI

```bash
./.venv/bin/python -m standalone_patch_assist.cli collect \
  --image "$OUT/image_identity.json" \
  --trivy-report "$OUT/trivy_report.json" \
  --finding "$CVE" \
  --policy "$OUT/collection_policy.json" \
  --output-dir "$OUT/collection"
```

**ผลลัพธ์หลัก:** `collection/evidence_bundle.json`

ตรวจสอบ Bundle

```bash
./.venv/bin/python -m standalone_patch_assist.cli validate \
  --bundle "$OUT/collection/evidence_bundle.json" \
  --output "$OUT/bundle_validation.json"

cat "$OUT/bundle_validation.json"
```

ตรวจว่าผล Validation เป็น `valid: true` และอ่านคำเตือนก่อนดำเนินการต่อ สถานะ Collection อาจเป็น `PARTIAL` แม้ Bundle จะผ่าน Validation

## 6. สร้าง Prompt v4

```bash
./.venv/bin/python -m standalone_patch_assist.cli generate \
  --bundle "$OUT/collection/evidence_bundle.json" \
  --strategy PACKAGE_CHANGE \
  --controls "$OUT/controls.json" \
  --output-dir "$OUT/generation"
```

ตรวจผลลัพธ์

```bash
ls -lh "$OUT/generation"
cat "$OUT/generation/readiness.json"
cat "$OUT/generation/final_prompt.txt"
```

หรือเปิด Prompt ด้วย Text Editor

```bash
xdg-open "$OUT/generation/final_prompt.txt"
```

เกณฑ์ผ่าน Demo คือสร้าง `final_prompt.txt` จาก Bundle รอบเดียวกันได้ โดยมี Mode `PATCH_GENERATION`, Generation Readiness `READY` และ Response Contract `standalone.patch-response/v4`

`READY` หมายถึงพร้อมสร้างข้อเสนอ ไม่ได้หมายถึงพร้อมรัน Patch หรือยืนยันว่า Package เวอร์ชันที่ต้องการมีอยู่ใน Repository

## 7. หยุด Container เป้าหมาย

เมื่อเก็บหลักฐานครบแล้ว ให้หยุด Container ที่สร้างสำหรับการทดลองนี้ แม้ขั้นตอนก่อนหน้าจะไม่ผ่านก็ตาม

```bash
docker stop "$VICTIM"
```

## สรุปการทำงาน

```text
Docker Image
    ↓
Start Isolated Container
    ↓
Trivy Scan + Local Package Evidence
    ↓
Prepare Identity, Policy and Controls
    ↓
collect → validate → generate
    ↓
final_prompt.txt (v4)
```

| ขั้นตอน | เครื่องมือ |
|---|---|
| เปิด Container | Docker |
| สแกนช่องโหว่ | Trivy ใน Workbench |
| ดึงหลักฐานเพิ่มเติม | Docker CP |
| เตรียม Input | Python |
| รวบรวมหลักฐาน | Evidence Collector |
| ตรวจ Bundle | Bundle Validator |
| สร้าง Prompt | Prompt Generator |

คำสั่งหลักของระบบมีสามคำสั่ง คือ `collect`, `validate` และ `generate` ส่วนขั้นตอนอื่นเป็นการเตรียมข้อมูลและตรวจผล

## ข้อจำกัดและที่มา

- คู่มือนี้ปรับจาก `USAGE.md` ของ LIVE-DEMO-02 ให้ใช้ตัวแปรและไดเรกทอรีใหม่เพื่อทำตามได้ง่ายขึ้น ยังไม่ได้รันคำสั่งฉบับปรับบนเครื่องผู้ใช้โดยตรง
- LIVE-DEMO-02 ผ่านการสร้าง Prompt โดยไม่แก้ Implementation ตามรายงาน Agent แต่ยังไม่ได้ทดสอบ LLM, Patch Execution หรือการตรวจช่องโหว่หลังแก้ไข
- Debian 8 ใน Image ตัวอย่างหมดระยะสนับสนุนแล้ว และยังไม่ทราบ Repository หรือเวอร์ชัน Package ที่มีให้ติดตั้งจริง จึงอาจได้ Collection `PARTIAL`
- ตัวอย่างนี้ใช้หลักฐานสำหรับ dpkg และ Package Change เท่านั้น ไม่ได้พิสูจน์การทำงานกับทุก Strategy หรือทุก Image
- หากเกิดข้อผิดพลาดระหว่าง Acceptance Test ให้บันทึกผลและหยุด ไม่แก้ Source Code เพื่อทำให้การทดลองผ่าน
