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
  "reason": "The installed Debian package openjdk-8-jre-headless at version 8u141-b15-1~deb9u1 in vulhub/tomcat:8.5.19 (Debian 9.1, amd64) is affected by CVE-2021-2163, with a minimum fixed version of 8u292-b10-0+deb9u1 (E02, F01-F10). Because package management uses dpkg (E01, F15) and user controls specify OS_PACKAGE, PACKAGE_REPOSITORY, MINIMUM_FIXED, and PACKAGE_CHANGE, the remediation upgrades openjdk-8-jre-headless to 8u292-b10-0+deb9u1 via apt-get while preserving existing configuration.",
  "evidence": [
    "E01",
    "E02"
  ],
  "requirements": [
    "package repository",
    "available package version",
    "runtime.version"
  ]
}
```

```sh
#!/bin/sh
set -eu

export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get install -y --only-upgrade -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" "openjdk-8-jre-headless=8u292-b10-0+deb9u1"
```
