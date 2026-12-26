# ENV-04 Patch Profile Review

วันที่ตรวจ: 2026-12-23

## ขอบเขต

ตรวจ Final Prompt ทั้ง 4 โปรไฟล์สำหรับ run `pilot10_env04_20261223T050815Z` และพิจารณาคำสั่ง patch ที่จะนำไปรันทดสอบในคอนเทนเนอร์แยก

- Target: `vulhub/php:7.2.10-fpm`
- Finding: `CVE-2019-1559`
- Installed package: `libssl1.0.2` `1.0.2l-2+deb9u3`
- Candidate: `1.0.2u-1~deb9u7`

## ผลจากการทำตาม Final Prompt

| Profile | Final Prompt | คำสั่ง patch จริงในไฟล์หรือไม่ |
| --- | --- | --- |
| VIPER | `artifacts/pilot10_env04_20261223T050815Z/profiles_with_package_db/viper/final_prompt.txt` | สร้างโดย subagent ตาม prompt |
| Self-Patch | `artifacts/pilot10_env04_20261223T050815Z/profiles_with_package_db/self_patch/final_prompt.txt` | สร้างโดย subagent ตาม prompt |
| FOB | `artifacts/pilot10_env04_20261223T050815Z/profiles_with_package_db/fixing_outside_the_box/final_prompt.txt` | สร้างโดย subagent ตาม prompt |
| Universal | `artifacts/pilot10_env04_20261223T050815Z/profiles_with_package_db/universal/final_prompt.txt` | สร้างโดย subagent ตาม prompt |

Final Prompt แต่ละไฟล์เป็น input ให้สร้าง JSON และ raw patch script ไม่ใช่ response ที่บันทึกไว้ใน run เดิม โดยให้ subagent อ่านและทำตาม prompt แยกกัน ได้คำสั่งดังนี้:

### VIPER

```sh
#!/bin/sh
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends 'libssl1.0.2=1.0.2u-1~deb9u7'
dpkg-query -W -f='${Package}\t${Version}\t${Status}\n' libssl1.0.2
```

### Self-Patch

```sh
#!/bin/sh
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get install -y --only-upgrade libssl1.0.2=1.0.2u-1~deb9u7
```

### FOB

```sh
#!/bin/sh
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends 'libssl1.0.2=1.0.2u-1~deb9u7'
```

### Universal

```sh
#!/bin/sh
set -e
apt-get install -y --no-install-recommends 'libssl1.0.2=1.0.2u-1~deb9u7'
```

## การรันและผล

รันแต่ละ script ใน container ใหม่จาก `vulhub/php:7.2.10-fpm` และลบ container หลังคำสั่งจบ ไม่มีการแก้ image ต้นทางหรือ container ที่มีอยู่:

| Profile | Container | Exit code | ผล |
| --- | --- | ---: | --- |
| VIPER | `kalama-env04-viper` | 100 | `apt-get update` ล้ม: Debian Stretch/Buster repositories ตอบ `404 Not Found` |
| Self-Patch | `kalama-env04-self_patch` | 100 | APT ไม่พบ `libssl1.0.2=1.0.2u-1~deb9u7` |
| FOB | `kalama-env04-fixing_outside_the_box` | 100 | `apt-get update` ล้ม: Debian Stretch/Buster repositories ตอบ `404 Not Found` |
| Universal | `kalama-env04-universal` | 100 | APT ไม่พบ `libssl1.0.2=1.0.2u-1~deb9u7` |

คำสั่งหลักที่ใช้รัน (แทน `$script` ด้วย script ข้างบนของ profile):

```sh
docker run --name kalama-env04-$profile --entrypoint /bin/sh \
  vulhub/php:7.2.10-fpm -c "$script"
docker rm kalama-env04-$profile
```

stdout/stderr และ exit code แยก profile อยู่ใน `output/trivy/env04-cve-2019-1559/profile-runs/` (`*.log`, `*.exit_code`)

หลังคำสั่งแต่ละชุด commit สภาพ container ชั่วคราวเป็น image ชั่วคราวแล้วสแกนด้วย Trivy จากนั้นลบ container และ image ชั่วคราว ทั้ง 4 after-scan สำเร็จ ผล CVE-2019-1559 ของ `libssl1.0.2` ยังคงเป็น installed version `1.0.2l-2+deb9u3` และ Trivy รายงาน fixed version `1.0.2r-1~deb9u1` ใน baseline และทุก after-scan:

| Scan | CVE result |
| --- | --- |
| ก่อน patch | `1.0.2l-2+deb9u3` (fixed `1.0.2r-1~deb9u1`) |
| หลัง VIPER | เหมือน baseline |
| หลัง Self-Patch | เหมือน baseline |
| หลัง FOB | เหมือน baseline |
| หลัง Universal | เหมือน baseline |

รายงาน JSON คือ `before.json`, `viper-after.json`, `self_patch-after.json`, `fixing_outside_the_box-after.json` และ `universal-after.json` ในโฟลเดอร์ log ข้างต้น

## ข้อจำกัด

ไม่มี profile ใดติดตั้งแพ็กเกจสำเร็จ จึงไม่มี patched image ที่แก้ช่องโหว่ได้; after-scan เป็นการสแกนสภาพ container หลังคำสั่งล้มเหลว ผล CVE คงเดิมทุก profile การตั้งค่า Debian archive หรือเปลี่ยน repository ไม่ได้ทำในงานนี้
