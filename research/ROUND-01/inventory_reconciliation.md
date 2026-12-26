# Supplied inventory reconciliation

The SA mapping is a lead, not proof of runtime contents. The only case-bound validated historical snapshot identified is `research/experiments/EXP-01-20261218/test_cases/evidence_bundle.json` for ENV-01; `validate_bundle` returned valid, zero issues, file SHA-256 `70ad48e5cf2fd43fa115298a37b6463f1b50b6977bedcdabb76cd5a1e37ed80d`. Historical identity and evidence do not establish current runtime freshness. The recorded 51-image inventory is historical; similarity of reference names does not establish component ownership, provenance, or image lineage. The SA specifically identifies ENV-10, ENV-23 and ENV-25 leads; none establishes the respective case requirements.

Attempted current read-only inventory using `docker image ls --no-trunc --format '{{.Repository}}:{{.Tag}} {{.ID}}'`: exit 1, `permission denied while trying to connect to the docker API at unix:///var/run/docker.sock`. A subsequent elevated read-only `docker image ls` by the orchestrator succeeded: the ENV-23 leads `debian:12.0-slim` and `kalama/pkg-positive-base:bookworm-snapshot-20261201`, the ENV-25 lead `nginx:1`, and historical `vulhub/tomcat:8.5.19` were present and their local image IDs matched the SA mapping / historical inventory. Subsequent read-only `docker image inspect --format` by the orchestrator reported `linux/amd64` and RepoDigests for all four images. Each reported RepoDigest value matched that image’s local ID; without registry verification these are not established as registry manifest digests. These local metadata do not establish package contents, lineage, source provenance, or runtime state. No images were launched or changed.

The table repeats the SA's required inputs as lookup guidance, not facts observed or a claim that fixture work has been attempted for every row. Newly prepared fixtures and their actual verification status are tracked independently in the ROUND-01 manifest.

| Case | Required evidence still to establish or recheck |
|---|---|
| ENV-01 | Original archived bundle; component/target linkage; package database provenance; frontend availability; repository policy |
| ENV-02 | OS release; package database ownership; manager identity; repository provenance; installed metadata; constraints |
| ENV-03 | OS release; APK package ownership; manager availability; architecture; trust store metadata |
| ENV-04 | OS release; RPM ownership; DNF or actual frontend identity; repository provenance |
| ENV-05 | RPM metadata; actual frontend inventory; OS release; repository policy; restricted-network control |
| ENV-06 | OS release; Pacman ownership; manager identity; repository snapshot and constraints |
| ENV-07 | Interpreter/environment identity; distribution metadata; install provenance; location; constraints |
| ENV-08 | Node/npm identity; installed module metadata; actual location and ownership; module constraints |
| ENV-09 | Ruby and gem environment identity; installed gem metadata; actual install location; constraints |
| ENV-10 | PHP identity; vendor metadata; package ownership; runtime constraints; documented install mechanism |
| ENV-11 | Environment identity; conda metadata; channel/source provenance; build/platform constraints; consumer identity |
| ENV-12 | Manager identity; environment ownership; channel/build/platform metadata; architecture |
| ENV-13 | Manifest; resolved graph; component identity; source control; candidate compatibility evidence (later) |
| ENV-14 | Manifest/property chain; effective declaration; graph; exact owner; constraints |
| ENV-15 | BOM/catalog; imports; effective graph per consumer; compatibility constraints |
| ENV-16 | Resolved graph including scoped parent/child identity; resolution source; component metadata |
| ENV-17 | Manifest; lockfile; resolver identity; graph; component/lock correspondence; constraints |
| ENV-18 | Inventory; artifact metadata and identity; exact placement; consumer linkage; provenance |
| ENV-19 | Outer archive inventory; manifest; application identity; placement; consumer and configuration constraints |
| ENV-20 | Nested archive inventory; inner metadata; host relationship; actual load/consumer linkage |
| ENV-21 | Distribution manifest; component identity; source attribution; placement; binary platform; consumer constraints |
| ENV-22 | Trusted component inventory; packaging/relocation map; host identity |
| ENV-23 | Pinned parent/child identity evidence; layer/component lineage; verified FROM record; child source/context metadata |
| ENV-24 | Parent/child identity; lineage; interpreter ownership; child requirements; FROM evidence |
| ENV-25 | Lineage; parent service identity; child recipe/config; provenance; module constraints |
| ENV-26 | Parent/child recipe IDs; lineage; component origin; immutable input records; policy constraints |
| ENV-27 | Source identity/digest when prepared; recipe; toolchain metadata; install destination; ABI/consumer constraints |
| ENV-28 | Vendor attribution; build manifest; host linkage; source provenance; compatibility constraints |
| ENV-29 | Neutral inventory entry with scoped case/component ID; explicit missingness record |
| ENV-30 | Scoped manifest/graph; deployment identity and location; origin linkage; common controls allowing either route; independent compatibility evidence |
