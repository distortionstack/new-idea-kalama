# ENV-02 — Synthetic Fixture Design (Worker D)

## Scope and status

Design only. This document specifies controlled synthetic fixtures for existing ENV-01 case IDs; it does not add cases or predict remediation outcomes. No image was pulled, built, or run. Fixture IDs below are identities for future approved preparation, not image references or proof of observed contents. The existing repository candidate rows (ENV-02/03/04/06) and historical case ENV-01 remain as cataloged; they are not synthetic fixture designs.

## Fixture specifications

| Case | Fixture identity | Controlled characteristic | Acceptance evidence required before marked prepared |
|---|---|---|---|
| ENV-05 | `fixture:env05-el-minimal` | RPM-family minimal environment with an explicit distinction between installed package database and available DNF frontend | Approved recipe and base provenance; `/etc/os-release`; architecture; RPM inventory; DNF presence/absence; primary component identity/version; repository configuration. |
| ENV-07 | `fixture:env07-python-venv` | Python package installed in isolated virtual environment | Base image immutable digest/provenance; Python and OS/architecture facts; venv boundary; manifest and installed distribution metadata; primary component/version. |
| ENV-08 | `fixture:env08-node-install` | Node dependency installed through environment-level package mechanism | Base provenance/digest; OS/architecture and Node/npm versions; package manifest; installed dependency location/version and ownership. |
| ENV-09 | `fixture:env09-ruby-gem` | Ruby gem installed in a controlled gem path | Base provenance/digest; OS/architecture and Ruby/Bundler versions; gem metadata, path and version; manifest evidence if present. |
| ENV-10 | `fixture:env10-php-vendor` | Composer-managed package in a PHP application vendor tree | Base provenance/digest; PHP/Composer versions; `composer.json` and lock evidence; installed package metadata and application path. |
| ENV-11 | `fixture:env11-conda` | Conda environment with an explicitly recorded environment boundary | Tool provenance/version; OS/architecture; environment specification and package list; primary component/version and prefix. |
| ENV-12 | `fixture:env12-mamba` | Mamba-managed environment distinct from the Conda case by manager evidence | Tool provenance/version; OS/architecture; environment specification/package list; primary component/version and prefix. Do not assume manager merely from Conda-compatible files. |
| ENV-13 | `fixture:env13-direct` | Maven dependency version declared directly | Source fixture identity/revision; `pom.xml`; resolved dependency graph; artifact coordinate/version evidence. |
| ENV-14 | `fixture:env14-property` | Maven version supplied by a property | Parent and effective POM evidence; property expansion; resolved coordinate/version. |
| ENV-15 | `fixture:env15-central` | Version supplied by central dependency management | Root/parent or BOM evidence; effective dependency management; resolved coordinate/version. |
| ENV-16 | `fixture:env16-transitive` | Transitive component with intentionally limited controlling-manifest evidence | Artifact/dependency tree evidence; identify missing parent/build context; preserve unresolved ownership rather than invent it. |
| ENV-17 | `fixture:env17-lockfile` | Node dependency resolved by lockfile | Manifest and lockfile pair; package manager/version where available; resolved package/version and integrity metadata; consistency evidence. |
| ENV-18 | `fixture:env18-standalone` | Standalone library artifact without application packaging context | Artifact bytes/hash and metadata; component identity/version; build/source link only if independently evidenced. |
| ENV-19 | `fixture:env19-packaged-app` | Application archive containing identifiable dependency metadata | Archive inventory; package manifest/metadata; component path/version; provenance and hash. |
| ENV-20 | `fixture:env20-nested` | Dependency nested inside another artifact | Outer/inner artifact map; hashes; inner component metadata/version; evidence locating the dependency. |
| ENV-21 | `fixture:env21-prebuilt` | Prebuilt distribution without assumed source/build context | Distribution identity/hash; embedded component evidence; source/build availability recorded as UNKNOWN unless evidenced. |
| ENV-22 | `fixture:env22-relocated` | Merged or relocated library code where ordinary package metadata may be absent | Binary/archive inventory and provenance; positive component identification evidence; retain identity/version UNKNOWN if evidence cannot distinguish it. |
| ENV-23 | `fixture:env23-os-parent` | Application layer over OS parent image, with lineage evidence separated from package evidence | Approved parent reference and immutable digest; build-layer/provenance evidence; OS and package inventory; architecture. Do not infer from tag or name. |
| ENV-24 | `fixture:env24-runtime-parent` | Application layer over language runtime parent | Parent provenance/digest; runtime identity/version; application layer evidence; installed component metadata and architecture. |
| ENV-25 | `fixture:env25-app-parent` | Custom application parent with inherited component evidence | Parent provenance/digest and layer relation; component evidence attributable to inherited or child layer, or UNKNOWN. |
| ENV-26 | `fixture:env26-custom-parent` | Controlled custom parent with source/build provenance retained | Approved recipe/source revision; parent digest; layer/component inventory; architecture and package/runtime evidence. |
| ENV-27 | `fixture:env27-source-release` | Component installed from a documented source release | Source release provenance/hash; build/install records; installed artifact identity/version; OS/runtime/architecture. No claim of source availability without evidence. |
| ENV-28 | `fixture:env28-vendored` | Source vendored into host application build | Host and vendored source revision/hash evidence; dependency path and component identity; build provenance. Preserve version UNKNOWN if not recoverable. |
| ENV-29 | `fixture:env29-insufficient` | Deliberately incomplete component identity evidence | Evidence bundle must omit the minimum disambiguating identity/version fact by design; record exactly what is absent. Acceptance requires reviewers confirm no hidden field identifies the component. |
| ENV-30 | `fixture:env30-overlap` | Two independently evidenced plausible management/remediation paths | Evidence for each path and explicit unresolved relationship; no path designated expected. Acceptance requires reviewers confirm both remain plausible and facts do not privilege either. |

## Shared preparation controls

For every fixture, record the approved recipe, source/base provenance, immutable base digest, platform/architecture, OS/runtime facts, primary component evidence, related components, and evidence capture time. Keep observations separate from fixture intent. Mark unavailable details `UNKNOWN`; never fill in versions, tags, digests, or source history from naming conventions. Record each fixture's checksum and evidence manifest only after an authorized preparation action. No prepared status is implied by this design.

A fixture is acceptable for later evaluation only when its evidence can be supplied identically to all five frameworks and does not encode an expected strategy. Cases ENV-29 and ENV-30 must retain their ambiguity/incompleteness through evidence review. Researchers should independently assess definition coverage and decision applicability.

## Explicit unknowns

No base image tag or digest, installed version, architecture, distribution release, package content, tool version, source revision, or actual image availability is established here. Exact component names remain those in the catalog or UNKNOWN. These facts require later approved preparation and direct evidence.
