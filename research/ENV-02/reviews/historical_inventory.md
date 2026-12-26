# ENV-02 — Historical inventory review

## Findings
- **Recorded fact (inventory):** `research/viper_ra_runs/default-20261217T190554Z/docker-image-inventory.txt` lists 51 local image records (`sha256` + `repo:tag`) captured in that run directory (historical snapshot; no live Docker query performed).
- **Recorded fact (environment snapshot):** `environment.json` records `vulhub/tomcat:8.5.19` (`sha256:dc42...1b91`, amd64/linux, repo digest present), `observed_at=2026-12-17T19:02:29.356791+00:00`, `evidence_mode=PRESERVED_SCAN_AND_ROOTFS_SNAPSHOT`, `current_docker_identity_verified=true`, `runtime_freshness=UNKNOWN`.
- **Recorded fact (catalog):** `research/ENV-01/environment_catalog.json` defines 30 cases (ENV-01..ENV-30); local inventory marked `UNAVAILABLE` at ENV-01 design time; most cases are synthetic fixture designs or official-repo candidates with `image_tag/digest=UNKNOWN`.
- **Reusable candidate (direct historical match):** `vulhub/tomcat:8.5.19` (inventory line 50, matches `environment.json`) aligns with ENV-01 historical reference (`image_reference_from_report` = `vulhub/tomcat:8.5.19`, tag `8.5.19`). Reuse is **image-level only**; ENV-01 still requires archived bundle/provenance/package/candidate evidence per catalog.
- **Potentially related images (not confirmed suitable):** `debian:12.0-slim` (line 45) is same family as ENV-23 Debian-base candidate but not the same fixture/design; `nginx:1` (line 38) same software name as ENV-25 component but not a documented parent-image fixture; multiple PHP images (lines 32,39-41,48-49,51) relate to PHP ecosystem but none are `docker.io/library/php` base candidate and ENV-10 needs Composer/vendor fixture, not a PHP runtime image alone.
- **No inventory match:** Ubuntu, Alpine, Fedora, Arch, official python/node/ruby base images, Conda/Mamba tooling images, and all synthetic fixture identities (ENV-05,07-22,26-30) have no corresponding image record in this snapshot.
- **Non-mapped recorded images:** Tomcat/Struts/Solr/vulhub app images, kalama-tomcat/kalama-imgtest/pkgtest/llmtest/imgcmd builds, ORT, metasploit, docker:27-cli, python/php misc variants — recorded in inventory but no ENV-01 case requests them.

## Case mapping (case_id -> potential existing image(s) / none / unknown)

| case_id | Potential existing image(s) in inventory | Status | Notes (fact vs inference) |
|---|---|---|---|
| ENV-01 | `vulhub/tomcat:8.5.19` (`sha256:dc42...1b91`, line 50; also `environment.json`) | potential reuse (image-level) | **Fact:** tag/sha matches historical report reference and environment.json. **Inference:** may satisfy "image exists" only; archived bundle/component/package/frontend/candidate evidence still missing per catalog. |
| ENV-02 | none | none | **Fact:** no `ubuntu` image in inventory. |
| ENV-03 | none | none | **Fact:** no `alpine` image in inventory. |
| ENV-04 | none | none | **Fact:** no `fedora` image in inventory. |
| ENV-05 | none | none | Synthetic fixture; no EL minimal fixture image recorded. |
| ENV-06 | none | none | **Fact:** no `archlinux` image in inventory. |
| ENV-07 | none | none | **Fact:** no `python` official/base image in inventory. |
| ENV-08 | none | none | **Fact:** no `node` image in inventory. |
| ENV-09 | none | none | **Fact:** no `ruby` image in inventory. |
| ENV-10 | `vulhub/php:*` (lines 39,40,41,48,49,51), `kalama/php:patched-vpse0` (32) | unknown / weak related | **Fact:** PHP images exist. **Inference:** not the official `docker.io/library/php` base candidate named by case; Composer/vendor fixture suitability unknown. |
| ENV-11 | none | none | No conda image recorded. |
| ENV-12 | none | none | No mamba image recorded. |
| ENV-13 | none | none | Synthetic Maven fixture; no fixture image recorded. |
| ENV-14 | none | none | Synthetic fixture; no image recorded. |
| ENV-15 | none | none | Synthetic fixture; no image recorded. |
| ENV-16 | none | none | Synthetic fixture; no image recorded. |
| ENV-17 | none | none | Synthetic Node lockfile fixture; no image recorded. |
| ENV-18 | none | none | Synthetic artifact fixture; no image recorded. |
| ENV-19 | none | none | Synthetic fixture; no image recorded. |
| ENV-20 | none | none | Synthetic fixture; no image recorded. |
| ENV-21 | none | none | Synthetic fixture; no image recorded. |
| ENV-22 | none | none | Synthetic fixture; no image recorded. |
| ENV-23 | `debian:12.0-slim` (`sha256:9bd0...2c77`, line 45) | unknown / weak related | **Fact:** Debian image exists. **Inference:** case wants Debian-base fixture with inherited `ca-certificates`; base-image suitability/provenance/platform/digest not verified against case design. |
| ENV-24 | none | none | **Fact:** no `python` image in inventory; runtime-parent fixture not present. |
| ENV-25 | `nginx:1` (`sha256:4c41...04a2`, line 38) | unknown / weak related | **Fact:** nginx image exists. **Inference:** case is custom app-parent fixture design; this image's role/provenance not verified for ENV-25. |
| ENV-26 | none | none | Custom parent fixture; no image recorded. |
| ENV-27 | none | none | Source-install fixture; no image recorded. |
| ENV-28 | none | none | Vendored-source fixture; no image recorded. |
| ENV-29 | none | none | Boundary fixture; no image recorded. |
| ENV-30 | none | none | Boundary fixture; no image recorded. |

## Evidence references
- `research/viper_ra_runs/default-20261217T190554Z/docker-image-inventory.txt:1-51` (image names/tags/sha256 snapshot).
- `research/viper_ra_runs/default-20261217T190554Z/environment.json:1-13` (tomcat image identity, observed_at, evidence_mode, runtime_freshness UNKNOWN).
- `research/ENV-01/environment_catalog.json:9-12` (local_inventory UNAVAILABLE), `:55-130` (ENV-01 historical case), `:131-2328` remaining case definitions/mapping fields.
- `research/ENV-01/preparation_plan.md:10-15` (inventory/provenance rules; do not infer image contents from names).

## Identified problems
- Inventory is a historical run snapshot (2026-12-17 path/date), not a verified current workstation inventory; current availability is UNKNOWN.
- Inventory contains only `sha256` + `repo:tag`; no digest provenance beyond ID, no OS/package/component/manager metadata, no architecture/platform for most rows.
- Only one case (ENV-01) has corroborating environment metadata (`environment.json`); all other images lack per-image environment evidence.
- Name/tag similarity (debian/nginx/php) is insufficient to claim case suitability; ENV-01 catalog explicitly warns not to infer contents from names.
- Many inventory images are kalama-built test/tool images (imgtest/pkgtest/llmtest/imgcmd/tomcat variants) with unclear provenance/purpose for ENV-01 cases.

## Recommended corrections
- Treat `docker-image-inventory.txt` as historical evidence only; obtain a fresh read-only inventory on the target researcher machine before reuse decisions.
- For any candidate reuse (ENV-01, ENV-23, ENV-25, ENV-10-related), record immutable digest, platform/arch, provenance/source, and case-relevant component evidence in a separate approved preparation record.
- For ENV-01, link reuse decision to archived bundle access (per catalog/prep plan), not image presence alone.
- Do not map kalama-* test images to ENV-01 cases without explicit purpose/provenance review.

## Unresolved uncertainties
- Whether any listed image still exists on the current researcher machine (no live check; daemon not queried).
- Actual contents/OS/package/component state of all images except partial identity for `vulhub/tomcat:8.5.19` from `environment.json`.
- Whether `debian:12.0-slim`, `nginx:1`, or any PHP image satisfies ENV-23/25/10 design constraints.
- Provenance and build inputs for `kalama/*` and `kalama-*` images.
- Whether ENV-01 archived bundle referenced by historical documents is accessible.
