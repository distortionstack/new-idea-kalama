# Component-bound active-profile replay — Pilot-10

Run: `component-bound-replay-20261223T204339Z`. Existing EvidenceBundles reused; no Trivy scan or collection run. Active profiles: VIPER, Self-Patch, FOB; Universal is separate. Ponta and Death were removed from active profiles before this replay.

Pre-replay component binding: **9/10 verified**. All 10 bundles contain the selected component and installed version bound to the component identity; ENV-27 lacks a verified `finding.affects` relation connecting `CVE-2024-28085` to `bsdutils`, so all four generators were blocked for that case. The verified relation exists in the bundles for ENV-03 and ENV-08, but VIPER decision results omit that relation evidence reference; Self-Patch also omits it and returns `INSUFFICIENT_EVIDENCE` for both cases. Other verified-case Viper/FOB decisions cite the relation reference.

| Case | Bound component / CVE | Binding | VIPER | Self-Patch | FOB | Universal |
|---|---|---|---|---|---|---|
| ENV-01 | `openjdk-8-jre-headless` / `CVE-2021-2163` | VERIFIED | `SELECTED` / READY / prompt | `SELECTED` / READY / prompt | `SELECTED` / READY / prompt | `UNIVERSAL` / READY / prompt |
| ENV-03 | `apache2` / `CVE-2022-36760` | VERIFIED | `SELECTED` / READY / prompt | `INSUFFICIENT_EVIDENCE` / NOT_AVAILABLE / no prompt | `SELECTED` / READY / prompt | `UNIVERSAL` / READY / prompt |
| ENV-04 | `apt` / `CVE-2019-3462` | VERIFIED | `SELECTED` / READY / prompt | `SELECTED` / READY / prompt | `SELECTED` / READY / prompt | `UNIVERSAL` / READY / prompt |
| ENV-07 | `apache2` / `CVE-2020-11984` | VERIFIED | `SELECTED` / READY / prompt | `SELECTED` / READY / prompt | `SELECTED` / READY / prompt | `UNIVERSAL` / READY / prompt |
| ENV-08 | `apache2` / `CVE-2022-36760` | VERIFIED | `SELECTED` / READY / prompt | `INSUFFICIENT_EVIDENCE` / NOT_AVAILABLE / no prompt | `SELECTED` / READY / prompt | `UNIVERSAL` / READY / prompt |
| ENV-11 | `apache2` / `CVE-2018-17199` | VERIFIED | `SELECTED` / READY / prompt | `SELECTED` / READY / prompt | `SELECTED` / READY / prompt | `UNIVERSAL` / READY / prompt |
| ENV-13 | `apt` / `CVE-2020-27350` | VERIFIED | `SELECTED` / READY / prompt | `SELECTED` / READY / prompt | `SELECTED` / READY / prompt | `UNIVERSAL` / READY / prompt |
| ENV-18 | `apt` / `CVE-2019-3462` | VERIFIED | `SELECTED` / READY / prompt | `SELECTED` / READY / prompt | `SELECTED` / READY / prompt | `UNIVERSAL` / READY / prompt |
| ENV-23 | `apt` / `CVE-2019-3462` | VERIFIED | `SELECTED` / READY / prompt | `SELECTED` / READY / prompt | `SELECTED` / READY / prompt | `UNIVERSAL` / READY / prompt |
| ENV-27 | `bsdutils` / `CVE-2024-28085` | BLOCKED_COMPONENT_BINDING | `BLOCKED_COMPONENT_BINDING` / NOT_RUN / no prompt | `BLOCKED_COMPONENT_BINDING` / NOT_RUN / no prompt | `BLOCKED_COMPONENT_BINDING` / NOT_RUN / no prompt | `BLOCKED_COMPONENT_BINDING` / NOT_RUN / no prompt |

Prompts ready: **34/40**. OpenCode calls: **0**. Patch attempts: **0**. After-scans: **0**.

All output and source snapshots are under this run directory. The initial failed runner run `component-bound-replay-20261223T204121Z` is preserved and marked invalidated; this run uses the corrected bundle path.
