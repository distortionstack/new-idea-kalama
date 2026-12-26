# Standalone Evidence Collector — Acquisition Capability Audit

## Verdict

The implemented providers are bounded, read-only processors of caller-supplied
records. They are not general acquisition clients. No provider invokes Docker,
Trivy, a package manager, a registry, an advisory service, a build command, or
a runtime inspection command.

The only live capability probe was a read-only Docker daemon check. It was
`BLOCKED` in this environment:

```text
docker info --format '{{.ServerVersion}}'
permission denied while trying to connect to the Docker API at unix:///var/run/docker.sock
exit=1
```

No Docker permissions were changed.

## Provider capability matrix

| Provider | Actual capability | Acquisition status | Boundary evidence |
|---|---|---|---|
| `trivy-import` | Parses caller-supplied Trivy JSON mapping, text, or bytes; emits bounded observations and source locators | `CALLER_SUPPLIED_ONLY` | [`adapter.py:1-5`](../standalone_evidence_collector/providers/adapters/trivy_import/adapter.py), [`adapter.py:301-311`](../standalone_evidence_collector/providers/adapters/trivy_import/adapter.py) |
| `trivy-image-binding` | Binds caller-supplied image identity fields; does not mutate the identity registry | `CALLER_SUPPLIED_ONLY` | [`provider.py:57-76`](../standalone_evidence_collector/providers/adapters/image_binding/provider.py) |
| `component-identity` | Normalizes caller-supplied component records and validates identity material | `CALLER_SUPPLIED_ONLY` | Provider spec has no external operation; identity writes are not exposed |
| `package-context` | Normalizes caller-supplied APK/dpkg-style package records and reads referenced identity views | `CALLER_SUPPLIED_ONLY` | [`provider.py:1-5`](../standalone_evidence_collector/providers/adapters/package_context/provider.py), [`provider.py:320-334`](../standalone_evidence_collector/providers/adapters/package_context/provider.py) |
| `candidate-availability` | Normalizes caller-supplied repository/version availability records and validates read-only references | `CALLER_SUPPLIED_ONLY` | [`provider.py:1-5`](../standalone_evidence_collector/providers/adapters/candidate_availability/provider.py), [`provider.py:363-370`](../standalone_evidence_collector/providers/adapters/candidate_availability/provider.py) |
| `maven-registry-metadata` | Converts caller-supplied repository, version, artifact URL, and availability metadata | `CALLER_SUPPLIED_ONLY` | [`provider.py:1-2`](../standalone_evidence_collector/providers/adapters/maven_registry_metadata/provider.py), [`provider.py:318-329`](../standalone_evidence_collector/providers/adapters/maven_registry_metadata/provider.py) |
| `advisory-lookup` | Converts caller-supplied advisory claims; does not verify target applicability | `CALLER_SUPPLIED_ONLY` | [`provider.py:1-5`](../standalone_evidence_collector/providers/adapters/advisory_lookup/provider.py) |
| `artifact-inspection` | Inspects supplied artifact bytes, POM metadata, and JAR manifest data in memory; computes local content hashes | `SUPPLIED_LOCAL_BYTES_ONLY` | [`adapter.py:1-5`](../standalone_evidence_collector/providers/adapters/artifact_inspection/adapter.py), [`adapter.py:380-401`](../standalone_evidence_collector/providers/adapters/artifact_inspection/adapter.py) |
| `dependency-graph` | Normalizes caller-supplied declarations, resolutions, installation origins, components, and edges | `CALLER_SUPPLIED_ONLY` | [`provider.py:1-6`](../standalone_evidence_collector/providers/adapters/dependency_graph/provider.py), [`provider.py:544-554`](../standalone_evidence_collector/providers/adapters/dependency_graph/provider.py) |
| `build-context` | Normalizes caller-supplied Dockerfile/build-stage/dependency/lineage records | `CALLER_SUPPLIED_ONLY` | [`provider.py:1-2`](../standalone_evidence_collector/providers/adapters/build_context/provider.py), [`provider.py:20-39`](../standalone_evidence_collector/providers/adapters/build_context/provider.py) |
| `runtime-observation` | Normalizes caller-supplied process, library, endpoint, container, and component-usage records | `CALLER_SUPPLIED_ONLY` | [`provider.py:13-28`](../standalone_evidence_collector/providers/adapters/runtime_observation/provider.py) |

All audited provider specifications are `read_only=True`. No audited provider
declares `network`, `docker`, filesystem-write, or storage-write operations.
The acquisition-boundary test also found no imports of `docker`, `requests`,
`httpx`, `urllib`, `subprocess`, or `socket` in provider adapter modules.

## Detailed findings

### Docker image inspection

There is no Docker inspection provider or Docker client path in the audited
provider set. `trivy-image-binding` processes identity values already present in
the work package; it does not inspect a local image or query a daemon.

The environment's Docker endpoint is `unix:///var/run/docker.sock`, but the
daemon check is permission-blocked. Therefore live image identity, image config,
filesystem, and runtime evidence are `BLOCKED`, not absent and not inferred.

### Trivy import and image identity

`trivy-import` accepts an already supplied JSON document. It validates schema,
embedded-content policy, provenance, candidate counts, snapshot bytes, and
observation locators. The test passed a controlled Trivy fixture as an in-memory
mapping while forbidding `open`, `subprocess.run`, and `socket.socket`; the
provider still collected observations.

Reading the fixture file is performed by the test harness, not by the provider.
No Trivy process is started.

### Package and repository metadata

`package-context` and `candidate-availability` do not run `dpkg`, `apk`, apt,
package-manager commands, repository queries, or identity writes. They require
caller-supplied package/availability records and preserve missing values as
warnings or partial results.

`maven-registry-metadata` similarly accepts metadata records only. A non-zero
`network_requests` claim is rejected by the provider boundary. With no records,
the current provider returns `FAILED` with no observations; this is a processing
status, not evidence that a package is unavailable.

### Advisory lookup

`advisory-lookup` does not contact NVD, OSV, vendor advisories, or another
service. With no supplied record for a requested vulnerability it returns
`PARTIAL`, `applicability_status: UNKNOWN`, and `UNKNOWN_VALUE`; it does not
publish negative evidence such as `NOT_AFFECTED`.

### Artifact inspection

`artifact-inspection` is the one provider with actual content parsing, but only
for bytes/metadata already supplied by the caller. It can parse POM/XML and JAR
manifest data, calculate a local content hash, and report publisher authenticity
as `NOT_CHECKED` or `INCONCLUSIVE`.

It does not open `local_path`, download `artifact_url`, load classes, or execute
artifact content. `input_transport: remote` is explicitly rejected with
`POLICY_BLOCKED`.

### Dependency, build, and runtime evidence

`dependency-graph` does not resolve dependencies or inspect artifacts. It keeps
declaration, resolution, installation origin, and graph edges distinct. A
non-zero network/download usage claim is rejected.

`build-context` does not read a Dockerfile from disk, run a build, inspect build
stages, or resolve a base image. `execution_performed` is explicitly `false`.

`runtime-observation` does not attach to a container, read `/proc`, inspect
loaded libraries, or query endpoints. `execution_performed` is explicitly
`false`; all runtime records are caller-supplied.

## UNKNOWN and BLOCKED handling

- Missing advisory data remains `UNKNOWN`/`PARTIAL`; it is not negative evidence.
- Unsupported remote artifact transport is `FAILED` with `POLICY_BLOCKED` and no observations.
- Docker daemon access is `BLOCKED` because of the host permission boundary.
- Missing Maven metadata currently yields `FAILED` with an empty observation batch; it does not yield a successful collection.
- Provider resource limits remain enforced for candidate counts, expansions, snapshot bytes, network requests, and download bytes.
- No provider marks fixture processing as live acquisition.

## Tests executed

Focused acquisition audit:

```text
PYTHONDONTWRITEBYTECODE=1 ./.venv/bin/python -m unittest discover -s standalone_evidence_collector/tests/acquisition -q
Ran 7 tests in 0.131s
OK
```

The tests cover:

- all 11 audited provider specifications and read-only operation declarations;
- static absence of process/network/Docker acquisition imports;
- in-memory Trivy import with forbidden file/process/socket access;
- supplied artifact bytes and remote-transport blocking;
- Maven/advisory caller-supplied boundaries and `UNKNOWN` preservation;
- dependency/build/runtime non-execution paths;
- safe Docker capability classification without permission changes.

Full collector regression suite:

```text
PYTHONDONTWRITEBYTECODE=1 ./.venv/bin/python -m unittest discover -s standalone_evidence_collector/tests -q
Ran 98 tests in 1.505s
OK
```

Compilation check:

```text
PYTHONDONTWRITEBYTECODE=1 ./.venv/bin/python -m compileall -q standalone_evidence_collector
passed
```

No network request, container start, exploit, patch, or host permission change
was performed.

## Changed files

- [`standalone_evidence_collector/tests/acquisition/test_acquisition_boundaries.py`](../standalone_evidence_collector/tests/acquisition/test_acquisition_boundaries.py)
- [`standalone_evidence_collector/tests/acquisition/__init__.py`](../standalone_evidence_collector/tests/acquisition/__init__.py)
- This report

No provider, contract, CLI, service, or legacy VIPER file was modified.

## Remaining limitation

The standalone collector currently requires an external caller or future
acquisition service to obtain Docker, package-manager, registry, advisory,
artifact-file, build-context, and runtime data. The existing providers can
validate and normalize those supplied records, but their fixture support must
not be advertised as live acquisition support.
