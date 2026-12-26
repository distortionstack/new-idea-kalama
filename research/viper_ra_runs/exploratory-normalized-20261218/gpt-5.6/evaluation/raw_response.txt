```json
{
  "status": "CONDITIONAL_PATCH_GENERATION",
  "target": "vulhub/tomcat:8.5.19",
  "cve": "CVE-2021-2163",
  "strategy": "PACKAGE_CHANGE",
  "components": [
    "openjdk-8-jre-headless"
  ],
  "candidate": {
    "identity": "openjdk-8-jre-headless",
    "version": "8u292-b10-0+deb9u1",
    "source": "configured Debian package repository"
  },
  "language": "POSIX_SH",
  "context": "TARGET_CONTAINER",
  "reason": "E02 identifies openjdk-8-jre-headless 8u141-b15-1~deb9u1 as affected by CVE-2021-2163 and gives 8u292-b10-0+deb9u1 as the fixed version. E01 identifies dpkg package management; repository identity and availability of the selected version remain preflight requirements.",
  "evidence": [
    "E02",
    "E01"
  ],
  "requirements": [
    "A configured Debian package repository must provide openjdk-8-jre-headless version 8u292-b10-0+deb9u1 for the target amd64 environment.",
    "An APT-compatible repository installation command must be available in the target container.",
    "Human approval is required before execution."
  ]
}
```

```sh
set -eu

apt-get install -y --no-install-recommends \
  openjdk-8-jre-headless=8u292-b10-0+deb9u1
```
