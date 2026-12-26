# ENV-01 revision 2 — scan to Viper prompt

- Run ID: `revision-02-run-20261223T175954Z`
- Image: `vulhub/tomcat:8.5.19` (immutable image ID and Trivy ArtifactID are in `run_summary.json`)
- Target: `CVE-2021-2163` / `openjdk-8-jre-headless` / `8u141-b15-1~deb9u1`; target occurrence was verified by name, installed version, and PURL in the fresh report.
- Scan: Trivy 0.74.0, offline flags, exit 0.
- Collection: `PARTIAL`, Bundle validates, 0 validation issues.
- Viper: `SELECTED`, `PACKAGE_CHANGE`; prompt readiness is `READY`. Decision still records missing apt/repository transaction evidence.
- One initial profile command failed with exit 2 because its output directory had been created in advance; that log is preserved under `profiles/viper/`. Retry to a fresh subdirectory succeeded.
- OpenCode, patch execution, and exploit retest were not run.
- Hashes and stage outcomes: `run_summary.json`.
