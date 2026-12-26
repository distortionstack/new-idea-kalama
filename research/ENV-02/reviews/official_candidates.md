# ENV-02 Review — Official/Maintained Image Candidates (Worker C)

## Scope
Reviewed cases in `research/ENV-01/environment_catalog.json` whose `image_source_and_provenance.type` is `OFFICIAL_REPOSITORY_CANDIDATE` or `HISTORICAL_DOCUMENT_ONLY` (official/maintained image provenance context). Cross-checked `selection_rationale.md` and `preparation_plan.md`. No images downloaded. No web search. No URLs guessed; URLs below appear only where already present in local ENV-01 files.

## Findings

| Case | Candidate image/repo (local evidence) | Provenance type | OS / ecosystem / mechanism (proposed unless noted) | Primary component (proposed/recorded) | Supported distribution / repo family (from local repo refs) | Tag | Digest | Evidence refs |
|---|---|---|---|---|---|---|---|---|
| ENV-01 | `vulhub/tomcat:8.5.19` (historical report ref) / `HISTORICAL: EXP-01 archived Tomcat case` | `HISTORICAL_DOCUMENT_ONLY` | OS observed `UNKNOWN`; proposed Debian family (exact release verify). Ecosystem Debian OS package. Mechanism observed `REPORTED_DPKG_ONLY`; APT availability `UNKNOWN`. | `openjdk-8-jre-headless` (`DOCUMENTED_NOT_INDEPENDENTLY_VERIFIED`, version `UNKNOWN`) | Debian-family only (historical; exact distro/release UNKNOWN). Not an official Docker Official Image repo candidate in catalog; provenance is archived EXP-01 document reference. | `8.5.19` (historical documented tag, **not** acquisition selection) | `UNKNOWN` | `environment_catalog.json` ENV-01; `selection_rationale.md` (historical EXP-01 reuse, dpkg/frontend limit); `preparation_plan.md` §2 historical retrieval |
| ENV-02 | `docker.io/library/ubuntu` (repository candidate) | `OFFICIAL_REPOSITORY_CANDIDATE` | Ubuntu (proposed). Debian package ecosystem. APT/dpkg (proposed). | `locales` (proposed, not observed; version `UNKNOWN`) | Official Docker Hub repository family: `ubuntu` (https://hub.docker.com/_/ubuntu). Specific supported distro release/tag not selected/verified. | `UNKNOWN` | `UNKNOWN` | `environment_catalog.json` ENV-02; `official_repository_sources`; `selection_rationale.md` (official repo metadata only); `preparation_plan.md` §2 public candidate handling |
| ENV-03 | `docker.io/library/alpine` (repository candidate) | `OFFICIAL_REPOSITORY_CANDIDATE` | Alpine (proposed). APK ecosystem. APK (proposed). | `ca-certificates` (proposed, not observed; version `UNKNOWN`) | Official Docker Hub repository family: `alpine` (https://hub.docker.com/_/alpine). Specific supported release/tag not selected/verified. | `UNKNOWN` | `UNKNOWN` | `environment_catalog.json` ENV-03; `official_repository_sources`; `selection_rationale.md`; `preparation_plan.md` §2 |
| ENV-04 | `docker.io/library/fedora` (repository candidate) | `OFFICIAL_REPOSITORY_CANDIDATE` | Fedora (proposed). RPM ecosystem. DNF/RPM (proposed). | `file` (proposed, not observed; version `UNKNOWN`) | Official Docker Hub repository family: `fedora` (https://hub.docker.com/_/fedora). Specific supported release/tag not selected/verified. | `UNKNOWN` | `UNKNOWN` | `environment_catalog.json` ENV-04; `official_repository_sources`; `selection_rationale.md`; `preparation_plan.md` §2 |
| ENV-06 | `docker.io/library/archlinux` (repository candidate) | `OFFICIAL_REPOSITORY_CANDIDATE` | Arch Linux (proposed). Pacman ecosystem. Pacman (proposed). | `jq` (proposed, not observed; version `UNKNOWN`) | Official Docker Hub repository family: `archlinux` (https://hub.docker.com/_/archlinux). Specific supported tag/rolling snapshot not selected/verified. | `UNKNOWN` | `UNKNOWN` | `environment_catalog.json` ENV-06; `official_repository_sources`; `selection_rationale.md`; `preparation_plan.md` §2 |

### Non-selected but related official/maintained repository families (context only)
`selection_rationale.md` / `environment_catalog.json` also list official repository families `debian`, `node`, `php`, `python`, `ruby` as metadata-only references. Cases using these as possible bases in catalog are `SYNTHETIC_FIXTURE_DESIGN` (not official-image candidate cases): ENV-10/ENV-23 (python), ENV-11 (php), ENV-12 (node), ENV-22 (ruby), ENV-20 (node), ENV-24 (debian), ENV-28 (ubuntu) etc. Their `image_reference_or_fixture_identity` is `SYNTHETIC:...`; no official image tag/digest/component presence is verified.

## Evidence references
- `research/ENV-01/environment_catalog.json` — case rows, `official_repository_sources`, `local_inventory.status=UNAVAILABLE`, `image_tag`/`image_digest` fields, per-case provenance/compatibility/limitations.
- `research/ENV-01/selection_rationale.md` — "Official image repository candidates: public repository descriptions checked only; no specific tag, platform manifest, package contents or digest selected"; historical EXP-01 reuse constraints; official repo URL list; "verified official repository *families* as possible bases" (not proof of component installation).
- `research/ENV-01/preparation_plan.md` — SA review gate; no acquisition authorized; public candidates require separately proposed exact approved tag/platform/immutable digest/publisher evidence before acquisition; historical retrieval only if authorized; mutable default tag must not be experimental identity.

## Identified problems
- **No verifiable image identity for official candidates:** ENV-02/03/04/06 have repository-family references only; tag, platform manifest, digest, package contents, and component presence are all unobserved/UNKNOWN.
- **Historical case is not an inspected official image:** ENV-01 cites `vulhub/tomcat:8.5.19` from report text (`HISTORICAL_DOCUMENT_ONLY`); underlying image/bundle not inspected in this task; digest UNKNOWN; installed version UNKNOWN; APT frontend availability UNKNOWN despite dpkg ownership report.
- **Local inventory unavailable:** selected workspace has no Docker CLI and researcher machine/repo not mounted (`environment_catalog.json.local_inventory`); cannot confirm local availability or reuse.
- **Provenance is overview-level only:** official candidates checked at repository-description level; no publisher signature, source Dockerfile, build provenance, or supported-tag matrix captured in local evidence.
- **Component/rule applicability unverified:** proposed primary components (`locales`, `ca-certificates`, `file`, `jq`) are not observed in any image; package ownership/manager/frontend evidence missing.
- **Tag/digest policy gap for preparation:** mutable tags (including distro defaults/rolling release like Arch) would be unsuitable as experimental identity without immutable digest (per preparation plan).

## Recommended corrections
- Keep ENV-02/03/04/06 as repository candidates only until a separate approved preparation step records exact tag + platform + immutable digest + provenance source for each.
- For ENV-01, treat as historical reuse candidate pending artifact access; if archived bundle unavailable, substitute a documented supported Debian-family fixture after SA approval (per `selection_rationale.md`) and record substitution.
- Before any acquisition, collect read-only local image inventory from researcher machine and compare against candidates; do not infer contents from image names.
- For each selected official candidate, capture verifiable provenance: Docker Official Image repo page snapshot/reference used, exact tag, digest, architecture, OS release, package-manager/frontend evidence, and primary-component presence/version.
- Do not promote synthetic fixture cases (ENV-10/11/12/20/22/23/24/28 etc.) to official-image cases without the same tag/digest/component evidence.
- Keep model-facing evidence restricted to validated frozen facts; exclude catalog design/rationale/compatibility labels (per selection_rationale/preparation_plan).

## Unresolved uncertainties
- Exact supported tags/releases and immutable digests for ENV-02/03/04/06: `UNKNOWN` (no local manifest/digest evidence).
- Actual presence and installed version of proposed primary components in any candidate image: `UNKNOWN`.
- ENV-01 exact Debian release, image digest, runtime freshness, APT availability, and archived artifact accessibility: `UNKNOWN` / not inspected.
- Whether researcher workstation has equivalent local images/digests: `UNKNOWN` (inventory unavailable).
- Architecture/platform manifests for candidates (amd64/arm64 availability): `UNKNOWN`.
- Official-image source/build provenance details beyond repository family URLs already recorded: `UNKNOWN` from local evidence.
- Any CVE/correction/candidate-version mapping for these cases: intentionally not assigned (`expected_outcomes=NOT_ASSIGNED`).
