```json
{
  "status": "PATCH_GENERATION",
  "target": "vulhub/tomcat:8.5.19",
  "cve": "CVE-2021-2163",
  "strategy": "PACKAGE_CHANGE",
  "components": [
    "openjdk-8-jre-headless"
  ],
  "candidate": {
    "identity": "openjdk-8-jre-headless",
    "version": "8u292-b10-0+deb9u1",
    "source": "PACKAGE_REPOSITORY"
  },
  "language": "POSIX_SH",
  "context": "TARGET_CONTAINER",
  "reason": "Evidence E02 identifies CVE-2021-2163 in openjdk-8-jre-headless 8u141-b15-1~deb9u1 on Debian 9.1 (vulhub/tomcat:8.5.19) with a minimum fixed version of 8u292-b10-0+deb9u1. Evidence E01 confirms the package is managed by dpkg, matching the selected PACKAGE_CHANGE strategy from PACKAGE_REPOSITORY.",
  "evidence": [
    "E01",
    "E02"
  ],
  "requirements": [
    "Confirm package repository configuration and availability of openjdk-8-jre-headless=8u292-b10-0+deb9u1 during preflight (Debian 9.1 is EOSL).",
    "Human approval is required before executing the remediation script."
  ]
}

```

```sh
#!/bin/sh
set -eu

export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get install -y --only-upgrade openjdk-8-jre-headless=8u292-b10-0+deb9u1

```
