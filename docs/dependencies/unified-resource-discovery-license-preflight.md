# Unified Resource Discovery Task 6 engineering license assessment

Status date: 2026-11-24

This report closes the dependency and provider-policy assessment for Task 6.  It
is an engineering assessment, not legal advice or approval.  It deliberately
does not implement a provider router, provider invocation, runtime diagnostics,
or metadata verification; those remain Task 7 work.

## Gate summary

| Gate | Decision | Basis |
| --- | --- | --- |
| Policy Assessment | **PASS** | The default production boundary has no unknown dependency that changes its allow/deny decisions. |
| Python wheel Distribution Readiness | **NOT_VERIFIED** | No production wheel was present.  The installed editable metadata is stale and is not a release artifact. |
| Go resolver Distribution Readiness | **NOT_VERIFIED** | The offline development build was assessed, but no production build target or release binary is defined. |
| Container Distribution Readiness | **NOT_VERIFIED** | No production container definition or image artifact was present. |
| `registries` Task 7 Development Authorization | **AUTHORIZED_FOR_DEVELOPMENT** | The reviewed dependency licenses do not block development for the assessed build closure. |
| `registries` Production Distribution Authorization | **NOT_VERIFIED** | A release artifact must reproduce the reviewed build closure and include the applicable notices. |
| `id2url` Task 7 Authorization | **DEFERRED** | It is optional, external-only, disabled by default, and not required for the MVP. |

`Policy Assessment = PASS` does not promote any `NOT_VERIFIED` distribution gate.

## Production and research boundary

The source manifest `pyproject.toml` declares `packageurl-python==0.17.6` and the
pre-existing `PyYAML>=6.0`.  There is no production requirements file, lockfile,
Dockerfile, `MANIFEST.in`, `setup.cfg`, `setup.py`, wheel, resolver bundle, or
container artifact in the inspected Task 6 surface.  `.opencode/package-lock.json`
is tooling state and is not part of the Python/Go distribution assessed here.

The installed editable `kalama-mvp` metadata lists only `PyYAML>=6.0`, while the
current `pyproject.toml` also lists `packageurl-python==0.17.6`.  That mismatch is
why installed editable metadata is not accepted as production artifact evidence.
No production import or packaging reference to `id2url` exists under `src/`,
`tests/`, or `pyproject.toml`.

`research/resource-discovery-benchmark/requirements-id2url.txt` and
`id2url_probe.py` are research-only.  Task 5 fixtures are evidence about provider
behavior, not production dependencies or distribution artifacts.

## Python dependency decisions

### `packageurl-python==0.17.6`

- Role: direct production dependency for PURL parsing and serialization.
- License: MIT.
- Python support: `>=3.8`; VIPER requires `>=3.10`.
- Installed metadata: all `Requires-Dist` entries are guarded by the `lint`,
  `test`, `build`, or `sqlalchemy` extras, so the base distribution declares no
  unconditional runtime dependency.
- Default policy: **ALLOWED**.
- Obligation: retain the upstream MIT copyright and permission notice.
- Artifact gate: **NOT_VERIFIED** because no production wheel was inspected and
  the installed `.dist-info` contains no bundled upstream license file.

The earlier preflight also recorded the published wheel SHA-256 as
`31a85c2717bc41dd818f3c62908685ff9eebcb68588213745b14a6ee9e7df7c9` and no
PyPI provenance attestation.  A future release process must verify that checksum
or its intentionally selected replacement and include the upstream notice.

Sources retained from the Task 3 preflight:

- <https://pypi.org/project/packageurl-python/0.17.6/>
- <https://github.com/package-url/packageurl-python/blob/main/mit.LICENSE>

### `PyYAML>=6.0`

This is a pre-existing whole-product dependency, not introduced by Unified
Resource Discovery.  The local environment contains `PyYAML 6.0.3` with MIT
metadata, but the source manifest is not locked to that version.  Its release
artifact and notice verification remain part of whole-product packaging, not
this provider gate.

### `id2url==0.1.2`

- Role: research-only Task 5 spike.
- License evidence: the existing Task 5 report records AGPL-3.0-or-later.
- Local wheel metadata and declared dependency markers/extras: **NOT_VERIFIED**;
  the wheel is neither installed nor present in the local pip cache.
- Default-distribution policy: **EXTERNAL_ONLY** and prohibited from the default
  distribution.
- Enabled by default: false.
- Auto-install, auto-detection, and production import: prohibited.
- Task 7: no adapter or subprocess integration is required for the MVP.

The unverified optional dependency graph does not block the default policy
because `id2url` is excluded rather than bundled.  Any future integration must
reopen both metadata and legal/distribution review; a separate process is not by
itself proof of license compatibility.

## Go resolver build evidence

The assessed binary was built from `tools/registry_resolver` with network access
disabled, `-mod=readonly`, the local Go toolchain, and `-trimpath`.

| Property | Observed value |
| --- | --- |
| Go toolchain | `go1.26.8` |
| Module directive | `go 1.26.0` |
| Target | `linux/amd64` (`GOAMD64=v1`) |
| CGO | `CGO_ENABLED=1` |
| Explicit build tags | none |
| Module replacements | none |
| VCS state | dirty (`vcs.modified=true`) |
| Linkage | dynamically linked ELF |
| Native runtime dependency | system `libc.so.6`; local package `libc6 2.43-2ubuntu2.7`, LGPL-2.1-or-later |

The local binary does not bundle `libc.so.6`; a future container or bundle that
does include libc must perform its own artifact-level license and notice review.
The CGO-dependent packages observed were `runtime/cgo`, `net`, and `os/user`.

The following 17 external modules were present in both `go list -deps` and the
temporary binary's `go version -m` output.  The count is an observation for this
build configuration, not an invariant.

| Module | Version | Relationship | License expression | Decision / notice |
| --- | --- | --- | --- | --- |
| `github.com/git-pkgs/purl` | `v0.2.1` | direct | MIT | ALLOWED; `git-pkgs-purl-v0.2.1.LICENSE` |
| `github.com/git-pkgs/registries` | `v0.14.0` | direct | MIT | ALLOWED; `git-pkgs-registries-v0.14.0.LICENSE` |
| `github.com/cenk/backoff` | `v2.2.1+incompatible` | indirect | MIT | ALLOWED; `cenk-backoff-v2.2.1.LICENSE` |
| `github.com/facebookgo/clock` | `v0.0.0-20150410010913-600d898af40a` | indirect | MIT | ALLOWED; `facebookgo-clock-600d898af40a.LICENSE` |
| `github.com/git-pkgs/artifacts` | `v0.2.1` | indirect | MIT | ALLOWED; `git-pkgs-artifacts-v0.2.1.LICENSE` |
| `github.com/git-pkgs/pom` | `v0.1.9` | indirect | MIT | ALLOWED; `git-pkgs-pom-v0.1.9.LICENSE` |
| `github.com/git-pkgs/spdx` | `v0.3.6` | indirect | MIT | ALLOWED; `git-pkgs-spdx-v0.3.6.LICENSE` |
| `github.com/git-pkgs/vers` | `v0.7.2` | indirect | MIT | ALLOWED; `git-pkgs-vers-v0.7.2.LICENSE` |
| `github.com/github/go-spdx/v2` | `v2.8.0` | indirect | MIT | ALLOWED; `github-go-spdx-v2.8.0.LICENSE` |
| `github.com/klauspost/compress` | `v1.20.3` | indirect | BSD-3-Clause AND Apache-2.0 AND MIT | ALLOWED; composite upstream license copied verbatim |
| `github.com/opencontainers/go-digest` | `v1.0.0` | indirect | Apache-2.0 | ALLOWED; code license copied; the unlinked documentation license is not a binary notice input |
| `github.com/package-url/packageurl-go` | `v0.1.7` | indirect | MIT | ALLOWED; `package-url-packageurl-go-v0.1.7.LICENSE` |
| `github.com/rs/dnscache` | `v0.0.0-20230804202142-fc85eb664529` | indirect | MIT | ALLOWED; `rs-dnscache-fc85eb664529.LICENSE` |
| `github.com/rubyist/circuitbreaker` | `v2.2.1+incompatible` | indirect | MIT | ALLOWED; `rubyist-circuitbreaker-v2.2.1.LICENSE` |
| `github.com/ulikunitz/xz` | `v0.5.17` | indirect | BSD-3-Clause | ALLOWED; `ulikunitz-xz-v0.5.17.LICENSE` |
| `go.yaml.in/yaml/v3` | `v3.0.6` | indirect | MIT AND Apache-2.0 | ALLOWED; both `LICENSE` and `NOTICE` copied |
| `golang.org/x/sync` | `v0.20.0` | indirect | BSD-3-Clause | ALLOWED; `golang-x-sync-v0.20.0.LICENSE` |

Go runtime code is compiled into the binary.  The installed Go 1.26.8 package's
complete Debian copyright/license record is preserved as
`go-runtime-1.26.8.COPYRIGHT`.  All resolver notice files are under
`licenses/unified-resource-discovery/go-resolver/` and are preparation material;
the repository currently has no packaging step that copies them into a release.

## Provider and ecosystem policy

`registries v0.14.0` is the only default provider candidate.  The allowlist for
Task 7 development is:

| Ecosystem | Development policy | Maximum evidence before Task 7 verifier |
| --- | --- | --- |
| Maven | ALLOWED | CANDIDATE_ONLY |
| npm | ALLOWED | CANDIDATE_ONLY |
| PyPI | ALLOWED | CANDIDATE_ONLY |
| Cargo | ALLOWED | CANDIDATE_ONLY |
| Go | UNSUPPORTED | none |
| NuGet | UNSUPPORTED | none |
| Composer | UNSUPPORTED | none |
| RubyGems | UNSUPPORTED | none |
| Hex | UNSUPPORTED | none |

`ALLOWED` authorizes Task 7 development; it does not mean a returned resource is
verified or distributable.  Task 5 `FOUND`, HTTP success, echoed versions,
computed URLs, and local hashes without a trusted expected digest never establish
`METADATA_VERIFIED`.

The status contract for Task 7 is:

- `UNSUPPORTED`: provider or ecosystem is outside the allowlist.
- `UNAVAILABLE`: an allowed provider is not usable at runtime.
- `CANDIDATE_ONLY`: a resource candidate exists without authoritative metadata
  verification.
- `METADATA_VERIFIED`: authoritative metadata satisfies the verification
  contract.

Task 7 must not fall back to latest, silently rewrite a requested version, strip
a Composer `v` prefix without evidence, or promote availability alone to
verification.

## Task 7 handoff contract

Task 6 defines, but does not implement, the following runtime behavior:

- enforce the provider and ecosystem allowlists;
- report provider name, exact version, license expression, enabled state,
  capability status, and a safe failure reason in diagnostics;
- return `UNAVAILABLE` without making the whole discovery pipeline fatal when an
  allowed provider is absent;
- add positive and negative exact-version tests per newly enabled ecosystem;
- connect provider output to the existing v2 artifacts without changing the
  meaning of `CANDIDATE_ONLY` or `METADATA_VERIFIED`.

No policy engine, provider factory, dynamic registration, `id2url` adapter,
runtime diagnostics implementation, router, verifier, schema field, or fallback
provider was added in Task 6.

## Offline verification record

The Go checks ran with `GOPROXY=off`, `GONOPROXY=none`, `GOSUMDB=off`,
`GOTOOLCHAIN=local`, `GOFLAGS=-mod=readonly`, and `GOTELEMETRY=off`:

```text
go test -count=1 ./...                                      PASS
go build -trimpath -o /tmp/viper-registry-resolver .       PASS
go version -m /tmp/viper-registry-resolver                 PASS
go list -deps -f '{{with .Module}}{{.Path}} {{.Version}}{{end}}' .
                                                               PASS
```

`tools/registry_resolver/main_test.go` only sends malformed or unversioned input,
which returns before registry access.  The sanitized fixture suite also passed:

```text
python -m unittest -v research/resource-discovery-benchmark/test_task5_fixtures.py
6 tests, PASS
```

No live provider call, Docker daemon/container, vulnerability scan, exploit,
dependency download, toolchain download, dependency upgrade, or production
packaging run was performed.
