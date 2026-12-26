# Log4Shell JAR-only evidence extraction

This note records how the evidence used by `prompt-v2.txt` was obtained. It
does not authorize execution of an LLM-generated patch. Human review remains
required before placing any generated shell command in
`command.confirmed`.

## Source material

- Target image: `vulhub/solr:8.11.0`
- Candidate Log4j version: `2.16.0`
- Existing discovery directory:
  `/home/distorion/Downloads/log4j-discovery`
- Existing experiment directory:
  `/home/distorion/Downloads/kalama-solr-update-experiment`
- Existing derived image:
  `kalama/solr:8.11.0-log4j-2.16.0`
- Existing runtime container: `kalama-solr-jar-demo`

No vulnerability scan was rerun while preparing this evidence pack. Existing
scan artifacts and the already-running derived container were reused.

## 0. Patch command execution contract

The Patch Form does not accept a Dockerfile. For a `HUMAN_COMMAND` action,
VIPER creates an isolated container from the evidence-bound source image and
runs the confirmed command as:

```text
docker exec <patch-workspace> sh -lc <command.confirmed>
```

This comes from the current implementation:

- `src/kalama/remediation/docker_backend.py:97-103` creates the patch
  workspace from the source image without overriding its user.
- `src/kalama/remediation/docker_backend.py:152-163` requires
  `execution_target: patch-workspace` and passes the command to `sh -lc`.
- `src/kalama/remediation/docker_backend.py:204-220` commits the modified
  workspace into the derived image after the command succeeds.

The source image execution metadata was extracted without changing the image:

```bash
docker image inspect \
  'vulhub/solr@sha256:fe2561b7ac823bf2467fa211935fc9399f9c29874ec7cbe733df35201649ba23' \
  --format '{{.Id}} {{json .Config.User}} {{json .Config.WorkingDir}} {{json .Config.Env}}'
```

Observed source identity and defaults:

```yaml
image_id: sha256:fe2561b7ac823bf2467fa211935fc9399f9c29874ec7cbe733df35201649ba23
configured_user: ""
effective_user: root
working_directory: /opt/solr
shell: /bin/sh
```

The already-running baseline container was then inspected read-only to verify
the effective UID, required utilities, and destination permissions:

```bash
docker exec cve-2021-44228-solr-1 sh -lc '
  printf "uid="; id -u
  printf "gid="; id -g
  printf "cwd="; pwd
  for name in sh curl sha256sum mktemp rm cp chmod; do
    command -v "$name" || exit 1
  done
  stat -c "%U:%G %a %n" \
    /opt/solr/server/lib/ext \
    /opt/solr/contrib/prometheus-exporter/lib \
    /opt/solr/server/lib/ext/log4j-core-2.14.1.jar \
    /opt/solr/contrib/prometheus-exporter/lib/log4j-core-2.14.1.jar
'
```

Observed result:

```text
uid=0
gid=0
cwd=/opt/solr
/bin/sh
/usr/bin/curl
/usr/bin/sha256sum
/bin/mktemp
/bin/rm
/bin/cp
/bin/chmod
root:root 755 /opt/solr/server/lib/ext
root:root 755 /opt/solr/contrib/prometheus-exporter/lib
root:root 644 /opt/solr/server/lib/ext/log4j-core-2.14.1.jar
root:root 644 /opt/solr/contrib/prometheus-exporter/lib/log4j-core-2.14.1.jar
```

This establishes that the proposed value must be a POSIX `sh` command for the
isolated patch workspace. It must not contain `FROM`, `RUN`, `docker`, or
`docker exec`.

## 1. Artifact identity and registry integrity

The Go registry resolver returned an exact Maven Central URL for each of the
six candidate artifacts. Each JAR had already been downloaded successfully.
Maven Central did not expose a `.sha256` sidecar for these artifacts, but its
HTTP response included `x-checksum-sha1`. The published SHA-1 was compared with
the SHA-1 calculated over the complete downloaded JAR. SHA-256 was calculated
locally to provide a strong content identifier for the patch command.

```bash
OUT="$HOME/Downloads/log4j-discovery"

for jar in "$OUT"/artifacts/*.jar; do
  headers="${jar}.headers"
  published_sha1="$(
    awk 'tolower($1)=="x-checksum-sha1:" {
      gsub("\r", "", $2)
      print $2
    }' "$headers" | tail -1
  )"
  calculated_sha1="$(sha1sum "$jar" | awk '{print $1}')"
  calculated_sha256="$(sha256sum "$jar" | awk '{print $1}')"

  printf '%s\t%s\t%s\t%s\n' \
    "$(basename "$jar")" \
    "$published_sha1" \
    "$calculated_sha1" \
    "$calculated_sha256"
done
```

Result: the Maven Central SHA-1 matched the calculated SHA-1 for all six
artifacts.

| Artifact | Maven Central SHA-1 | Calculated SHA-256 |
|---|---|---|
| `log4j-1.2-api-2.16.0.jar` | `ecbcfa4162e35b831705e97bbee546f81280ee6f` | `56a87eded437e3844f91a4a2d5f1524ef8f0814b8229317c9b096e9ecdbac8b1` |
| `log4j-api-2.16.0.jar` | `4727d93a76616ffc4149dffac5801827c0f4ac71` | `cbbcef7b57fef115a788395e6e11cdf92c01c1d606652c493d40d3c81766b9fc` |
| `log4j-core-2.16.0.jar` | `ca12fb3902ecfcba1e1357ebfc55407acec30ede` | `5d241620b10e3f1475320bc9552cf7bcfa27eeb9b1b6a891449e76db4b4a02a8` |
| `log4j-layout-template-json-2.16.0.jar` | `257d34c9f0942a834ddd972f177c4e8c7da877cc` | `0156bf1d30d9ed50938af2021b26824e7ffab954dff71086eec36f5d6768a166` |
| `log4j-slf4j-impl-2.16.0.jar` | `d4cc7712ebb4744681db815679248e4312f61b32` | `c35ad67a6887e90b8ec4827e8b893d5dd5171d2445fc9da6ebb07578346df3f4` |
| `log4j-web-2.16.0.jar` | `4bf36dca045fa113f625324013fbf57f938cd1c3` | `46aad13aedd846f75767c3ddb946213e14abc2e9d9bad3ebfd89f47610bd23ce` |

The chain of evidence is therefore:

```text
Maven Central response header SHA-1
  = calculated SHA-1 of downloaded JAR
  -> calculated SHA-256 identifies those same downloaded bytes
```

## 2. Candidate manifest and Java bytecode

All nine candidate file instances were copied from the derived image. Their
manifests reported `Implementation-Version: 2.16.0`, Apache Log4j identities,
and `Build-Jdk: 1.8.0_312`.

For each JAR, one ordinary class outside `META-INF/versions/` was inspected:

```bash
OUT="$HOME/Downloads/log4j-discovery/runtime"

for jar in "$OUT"/installed-jars/*.jar; do
  class_entry="$(
    unzip -Z1 "$jar" |
      awk '/\.class$/ && !/module-info\.class$/ && !/^META-INF\/versions\// {
        print
        exit
      }'
  )"
  class_name="${class_entry%.class}"
  class_name="${class_name//\//.}"
  major="$(
    javap -verbose -classpath "$jar" "$class_name" 2>/dev/null |
      awk '/major version:/ {print $3; exit}'
  )"
  printf '%s\t%s\tmajor=%s\n' "$(basename "$jar")" "$class_name" "$major"
done
```

Result: all nine instances reported class major version `52`, which is Java 8.
The target JVM also reported Java `1.8.0_102` and class version `52.0`.

## 3. Dependency classification

The deps.dev `:requirements` responses were inspected in addition to the
resolved graph. Dependencies were classified using Maven scope, type, and
optional flags instead of treating every graph node as a mandatory runtime
replacement.

```bash
OUT="$HOME/Downloads/log4j-discovery"

for file in "$OUT"/deps/*-requirements.json; do
  jq --arg root "$(basename "$file" -requirements.json)" '{
    root: $root,
    dependencies: [
      .maven.dependencies[]? | {
        name: (.resolvedName // .name),
        version: (.resolvedVersion // .version),
        scope: (.resolvedScope // .scope // "compile"),
        type: (.resolvedType // .type // "jar"),
        optional: (.resolvedOptional // .optional)
      }
    ]
  }' "$file"
done
```

Findings:

- `log4j-api-java9` and `log4j-core-java9` are `provided` ZIP build inputs.
  They are not Java 8 runtime JAR replacements.
- `org.osgi.core` and `javax.servlet-api` are `provided` dependencies.
- Log4j Core feature integrations are optional and are not blanket upgrade
  requirements.
- `log4j-slf4j-impl` is the binding for the installed SLF4J 1.7 line. The
  target contains SLF4J `1.7.24`; the candidate metadata resolves `1.7.25`.
  The runtime experiment passed with the installed `1.7.24`, but this does not
  prove compatibility for every application code path.

The generic deps.dev graph remains `PARTIAL` because it could not resolve the
two Java 9 build ZIPs. The Java 8 runtime assessment records them as scoped
exclusions rather than silently deleting the errors.

## 4. Filesystem mapping and runtime evidence

Filesystem inspection found nine old Log4j `2.14.1` file instances: six under
`server/lib/ext` and three under the Prometheus Exporter. The derived image has
the same nine positions with `2.16.0` filenames.

The already-running derived container was inspected without restarting it:

```bash
docker exec kalama-solr-jar-demo sh -lc '
  java_pid=""
  for proc in /proc/[0-9]*; do
    command_line="$(tr "\000" " " < "$proc/cmdline" 2>/dev/null)"
    case "$command_line" in
      *java*) java_pid="${proc##*/}"; break ;;
    esac
  done
  ls -l "/proc/$java_pid/fd"
' | grep -E 'log4j[^ ]*\.jar'
```

The Solr JVM held open all six `server/lib/ext` Log4j `2.16.0` JARs. This is
stronger than filesystem presence alone: the running JVM had opened the
replacement artifacts.

The existing core was named `demo`, not `smoke`. The read-only runtime query
was therefore:

```bash
docker exec kalama-solr-jar-demo sh -lc \
  'curl -fsS "http://127.0.0.1:8983/solr/demo/select?q=%2A%3A%2A&rows=1&wt=json"' |
  jq '{status:.responseHeader.status,numFound:.response.numFound,docs:.response.docs}'
```

Observed result:

```json
{
  "status": 0,
  "numFound": 46
}
```

Existing experiment evidence also records that CVE-2021-44228 and
CVE-2021-45046 were absent from the JAR-only image's Trivy result. Those scans
were not rerun for this prompt update.

## 5. Compatibility conclusion and remaining unknowns

The evidence supports these exact statements:

```yaml
artifact_registry_integrity: VERIFIED
artifact_registry_integrity_count: 6/6
candidate_artifact_identity: VERIFIED
candidate_java_bytecode_compatibility: VERIFIED
target_java_runtime: Java 8
target_solr_version_preserved: 8.11.0
filesystem_replacement_coverage: 9/9
server_jvm_opened_candidate_jars: 6/6
solr_system_endpoint: PASS
solr_demo_query: PASS
tested_environment_compatibility: VERIFIED
vendor_supported_jar_only_replacement: UNKNOWN
prometheus_exporter_runtime_test: NOT_RUN
full_production_regression_coverage: NOT_ESTABLISHED
```

The prompt must not transform `tested_environment_compatibility: VERIFIED`
into a claim that Apache supports this custom composition. For production,
the full Solr upgrade remains the vendor-aligned approach.

## 6. Patch-workspace validation command

VIPER executes `validation_command.confirmed` in the patch workspace after the
patch action succeeds but before the derived image is committed and started.
Solr is therefore not running during this phase. The generated validation
command is intentionally limited to read-only filesystem checks:

- verify the SHA-256 of all nine installed `2.16.0` JAR instances;
- verify that all nine discovered `2.14.1` paths are absent;
- make no filesystem changes and perform no network or service operation.

Runtime checks such as the Solr HTTP query, logs, opened JAR file descriptors,
and Prometheus Exporter require a separate after-start validation phase. They
must not be inferred into the current patch-workspace validation command.

The prompt writes this proposal to
`/tmp/kalama-log4j-validation.sh`, validates it with `/bin/sh -n`, and reports
its SHA-256 separately from the patch command. Neither generated file is
executed by the authoring agent.

## 7. Required deterministic checks after the LLM

Prompt wording is not a security boundary. The agent now writes the proposals
directly to `/tmp/kalama-log4j-patch.sh` and
`/tmp/kalama-log4j-validation.sh` so a web Markdown renderer never touches the
reviewed bytes. Before either file can be placed in its corresponding Patch
Form field, deterministic code should reject it unless all of these checks
pass:

1. The model returns `INSUFFICIENT_EVIDENCE`, `OUTPUT_FILE_INVALID`, or the
   exact paths, separate file SHA-256 values, and syntax status for both files
   defined by the prompt.
2. Each reported SHA-256 equals a fresh SHA-256 over the corresponding exact
   file bytes.
3. Both files are raw shell text with no JSON/YAML wrapper, Markdown fence,
   Markdown link, explanation, or escaped identifier such as `WORK\_DIR`.
4. The command contains no Dockerfile or host orchestration tokens:
   `FROM`, `RUN`, `docker`, or `docker exec`.
5. Every URL exactly equals an evidence URL and uses HTTPS.
6. Every artifact SHA-256 exactly equals an evidence SHA-256.
7. All six downloads complete and pass `sha256sum -c` before any path under
   `/opt/solr` is modified.
8. Removal targets exactly equal the nine discovered `2.14.1` paths.
9. Destination paths exactly equal the nine approved `2.16.0` paths.
10. The command does not rename `2.16.0` bytes to a `2.14.1` filename.
11. `/bin/sh -n` succeeds for both generated files without executing either
    one.
12. Temporary cleanup is restricted to the directory returned by `mktemp -d`;
    broad, empty, or unresolved deletion targets are rejected.
13. No scan, exploit, service launch, smoke test, or post-patch validation
    command is embedded in the patch command.
14. The validation command verifies exactly nine new hashes and exactly nine
    old-path absences, performs no mutation, and contains no network, service,
    scan, or exploit command.
15. The results remain suggestions until a human reads both verified files and
    places their exact content in `command.confirmed` and
    `validation_command.confirmed`.
