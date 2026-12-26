"""Runtime bridge from bounded acquisition modules to frozen provider inputs.

The bridge owns orchestration and provenance materialization.  Acquisition
modules remain read-only and provider adapters remain pure validators.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
from typing import Any, Mapping, Sequence
from uuid import UUID

from standalone_evidence_collector.acquisition.advisory import acquire_advisories
from standalone_evidence_collector.acquisition.artifact import acquire_artifacts
from standalone_evidence_collector.acquisition.docker import DockerAcquisition
from standalone_evidence_collector.acquisition.local import acquire_local_context
from standalone_evidence_collector.acquisition.maven import acquire_maven
from standalone_evidence_collector.acquisition.package import acquire_package_evidence
from standalone_evidence_collector.identity import IdentityConflictError, UnknownIdentityError, deterministic_identity_key
from standalone_evidence_collector.serialization import canonical_bytes
from standalone_evidence_collector.validation import deterministic_hash_key


_ECOSYSTEM_ALIASES = {
    "deb": "debian",
    "dpkg": "debian",
    "apk": "alpine",
    "rpm": "redhat",
    "jar": "maven",
}


@dataclass(frozen=True)
class AcquisitionRuntimeResult:
    supporting_evidence: Mapping[str, Any]
    sources: tuple[Mapping[str, Any], ...] = ()
    acquisitions: tuple[Mapping[str, Any], ...] = ()
    contents: tuple[Mapping[str, Any], ...] = ()
    snapshots: tuple[Mapping[str, Any], ...] = ()
    evidence_references: tuple[Mapping[str, Any], ...] = ()
    errors: tuple[Mapping[str, Any], ...] = ()
    warnings: tuple[Mapping[str, Any], ...] = ()
    gaps: tuple[Mapping[str, Any], ...] = ()
    statuses: Mapping[str, str] = field(default_factory=dict)


def _uuid(seed: Any) -> str:
    raw = bytearray(hashlib.sha256(canonical_bytes(seed)).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(raw)))


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _records(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, Mapping):
        return [deepcopy(dict(value))]
    if isinstance(value, (list, tuple)):
        return [deepcopy(dict(item)) for item in value if isinstance(item, Mapping)]
    return []


def _unique_records(values: Sequence[Mapping[str, Any]], key: str) -> tuple[Mapping[str, Any], ...]:
    result: dict[Any, Mapping[str, Any]] = {}
    for item in values:
        if not isinstance(item, Mapping):
            continue
        identity = item.get(key)
        if identity is None:
            continue
        result.setdefault(identity, item)
    return tuple(result.values())


def _result_mapping(result: Any) -> dict[str, Any]:
    if isinstance(result, Mapping):
        return deepcopy(dict(result))
    for name in ("to_record", "to_mapping"):
        method = getattr(result, name, None)
        if callable(method):
            value = method()
            if isinstance(value, Mapping):
                return deepcopy(dict(value))
    names = (
        "status", "metadata_records", "artifact_records", "advisories", "records",
        "provider_inputs", "sources", "warnings", "errors", "gaps", "resource_usage",
    )
    return {name: deepcopy(getattr(result, name)) for name in names if hasattr(result, name)}


def _purl_parts(purl: Any) -> tuple[str | None, str | None, str | None]:
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None, None, None
    body = purl[4:].split("?", 1)[0].split("#", 1)[0]
    ecosystem, _, rest = body.partition("/")
    if not ecosystem or not rest:
        return None, None, None
    version = None
    rest, sep, version_part = rest.partition("@")
    if sep:
        version = version_part or None
    parts = rest.split("/")
    name = parts[-1] if parts else None
    namespace = ".".join(parts[:-1]) if len(parts) > 1 else None
    return ecosystem, namespace, name


def _iter_trivy_components(report: Any, *, limit: int = 256) -> list[dict[str, Any]]:
    if not isinstance(report, Mapping):
        return []
    results = report.get("Results", report.get("results", ()))
    if not isinstance(results, (list, tuple)):
        return []
    found: list[dict[str, Any]] = []
    for result in results[:limit]:
        if not isinstance(result, Mapping):
            continue
        package_rows = result.get("Vulnerabilities", result.get("vulnerabilities", ()))
        if not isinstance(package_rows, (list, tuple)):
            package_rows = result.get("Packages", result.get("packages", ()))
        if not isinstance(package_rows, (list, tuple)):
            continue
        for row in package_rows[:limit]:
            if not isinstance(row, Mapping):
                continue
            identifier = row.get("PkgIdentifier", row.get("pkg_identifier", {}))
            if not isinstance(identifier, Mapping):
                identifier = {}
            purl = identifier.get("PURL", identifier.get("purl"))
            ecosystem, namespace, purl_name = _purl_parts(purl)
            name = row.get("PkgName", row.get("pkg_name", row.get("name", purl_name)))
            # Maven coordinates are the authoritative component name when a
            # scanner emits the group:artifact form in PkgName.
            if ecosystem in {"maven", "java", "jar", "gradle"} and purl_name:
                name = purl_name
            version = row.get("InstalledVersion", row.get("installed_version", row.get("version")))
            if not isinstance(name, str) or not name:
                continue
            item = {
                "name": name,
                "version": version if isinstance(version, str) and version else None,
                "purl": purl if isinstance(purl, str) and purl else None,
                "ecosystem": ecosystem or str(result.get("Type", result.get("type", ""))).lower() or None,
                "namespace": namespace,
                "location": row.get("PkgPath", row.get("path")),
                "class": result.get("Class", result.get("class")),
                "type": result.get("Type", result.get("type")),
            }
            key = canonical_bytes({key: item.get(key) for key in ("name", "version", "purl", "location")})
            if not any(canonical_bytes({key: existing.get(key) for key in ("name", "version", "purl", "location")}) == key for existing in found):
                found.append(item)
            if len(found) >= limit:
                return found
    return found


def _selected_fixed_versions(report: Any, selection: Any) -> dict[str, str]:
    """Return scanner-declared fixed versions keyed by package name.

    This is a discovery target only; the value is never treated as proof of
    availability.  Availability still comes from the configured repository
    metadata source and its provenance.
    """
    if isinstance(selection, str):
        selectors = {selection}
    elif isinstance(selection, Mapping):
        raw = selection.get("vulnerability_ids", selection.get("cves", selection.get("cve", ())))
        selectors = {raw} if isinstance(raw, str) else {item for item in raw or () if isinstance(item, str)}
    else:
        selectors = {item for item in selection or () if isinstance(item, str)}
    result: dict[str, str] = {}
    for item in (report.get("Results", ()) if isinstance(report, Mapping) else ()):
        if not isinstance(item, Mapping):
            continue
        for vulnerability in item.get("Vulnerabilities", ()) or ():
            if not isinstance(vulnerability, Mapping) or (selectors and vulnerability.get("VulnerabilityID") not in selectors):
                continue
            name, fixed = vulnerability.get("PkgName"), vulnerability.get("FixedVersion")
            if isinstance(name, str) and name and isinstance(fixed, str) and fixed:
                result.setdefault(name, fixed)
    return result


def _debian_repository_metadata(policy: Mapping[str, Any], target_image: Mapping[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return explicitly allowlisted Debian metadata sources after target matching.

    A URL is never inferred from ``FixedVersion``.  The caller must provide the
    target context and the exact metadata locator in policy; mismatches remain
    an acquisition gap instead of silently selecting another release.
    """
    config = policy.get("debian_repository_metadata")
    if not isinstance(config, Mapping):
        return (), ()
    family = str(_mapping(target_image.get("os")).get("Family", "")).casefold()
    distribution = str(config.get("distribution", "")).casefold()
    release = str(config.get("release", ""))
    architecture = str(config.get("architecture", ""))
    target_release = str(_mapping(target_image.get("os")).get("Name", ""))
    target_architecture = str(target_image.get("architecture", ""))
    if family != "debian" or distribution != family or not release or release != target_release or architecture != target_architecture:
        return (), ("Debian repository metadata context does not match target distribution, release, or architecture",)
    urls = config.get("urls", config.get("metadata_urls", ()))
    paths = config.get("paths", config.get("metadata_paths", ()))
    if isinstance(urls, str):
        urls = (urls,)
    if isinstance(paths, str):
        paths = (paths,)
    return tuple(str(item) for item in (urls or ()) if str(item).strip()), tuple(str(item) for item in (paths or ()) if str(item).strip())


def _find_subject(registry: Any, subject_kind: str, identity: Mapping[str, Any]) -> dict[str, Any] | None:
    key = deterministic_identity_key({"kind": subject_kind, **dict(identity)}, key_type="candidate")
    for item in registry.records().get("subjects", ()):
        if item.get("subject_kind") == subject_kind and item.get("identity_key") == key:
            return item
    return None


def _component_records(
    registry: Any,
    components: Sequence[Mapping[str, Any]],
    provenance: Mapping[str, Any],
    evidence_reference_id: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    records: list[dict[str, Any]] = []
    refs: list[dict[str, Any]] = []
    for component in components:
        identity = {
            key: component[key]
            for key in ("purl", "name", "version", "ecosystem", "namespace", "location")
            if component.get(key) is not None
        }
        if not identity:
            continue
        raw_ecosystem = identity.get("ecosystem")
        identity["ecosystem"] = _ECOSYSTEM_ALIASES.get(identity.get("ecosystem"), identity.get("ecosystem"))
        component_identity = {key: value for key, value in identity.items() if key != "location"}
        subject = _find_subject(registry, "component", component_identity)
        if subject is None:
            subject = registry.register_subject("component", component_identity, display_name=str(component.get("name")))
        instance = None
        if identity.get("location") is not None:
            instance_identity = {"component": component_identity, "location": identity["location"]}
            instance = _find_subject(registry, "component_instance", instance_identity)
            if instance is None:
                instance = registry.register_subject("component_instance", instance_identity, display_name=str(component.get("name")))
        locator = component.get("location")
        base_locator = provenance.get("locator")
        component_provenance = {
            key: provenance[key]
            for key in (
                "source_identity_id",
                "acquisition_event_id",
                "snapshot_identity_id",
                "content_identity_id",
            )
            if key in provenance
        }
        component_provenance["locator"] = deepcopy(base_locator) if isinstance(base_locator, Mapping) else {
            "kind": "file_path" if isinstance(locator, str) and locator else "provider_record",
            "value": str(locator) if isinstance(locator, str) and locator else f"trivy:component:{subject['subject_id']}",
        }
        record = {
            "component_subject_id": subject["subject_id"],
            "component_instance_subject_id": instance["subject_id"] if instance is not None else None,
            "name": identity.get("name"),
            "version": identity.get("version"),
            "purl": identity.get("purl"),
            # Keep the PURL-compatible spelling for the component adapter;
            # the registered subject uses the canonical alias above and the
            # assembler normalizes the observation value for comparisons.
            "ecosystem": raw_ecosystem,
            "namespace": identity.get("namespace"),
            "location": identity.get("location"),
            "provenance": component_provenance,
            "evidence_reference_ids": [evidence_reference_id],
            "observed_at": provenance.get("observed_at", "1970-01-01T00:00:00Z"),
        }
        records.append({key: value for key, value in record.items() if value is not None})
        refs.append({"component": component, "subject": subject})
    return records, refs


def _identity_refs(registry: Any, component: Mapping[str, Any], subject_id: str, candidate_version: str | None = None) -> dict[str, Any]:
    name = str(component.get("name", "component"))
    identity = {
        key: component[key]
        for key in ("purl", "name", "version", "ecosystem", "namespace")
        if component.get(key) is not None
    }
    if not identity:
        identity = {"name": name, "version": str(component.get("version", "unknown")), "ecosystem": str(component.get("ecosystem", "other"))}
    if candidate_version:
        identity["version"] = candidate_version
        if isinstance(identity.get("purl"), str) and "@" in identity["purl"]:
            prefix, suffix = identity["purl"].split("@", 1)
            query = "?" + suffix.split("?", 1)[1] if "?" in suffix else ""
            identity["purl"] = prefix + "@" + candidate_version + query
    try:
        candidate = registry.register_candidate("package", name, identity=identity)
    except IdentityConflictError:
        candidate = registry.find_candidate(deterministic_identity_key(identity, key_type="candidate"))
    location = component.get("location")
    locator = {"kind": "file_path", "value": str(location)} if isinstance(location, str) and location else {"kind": "provider_record", "value": f"trivy:component:{subject_id}"}
    resource_identity = {"locator": locator, "candidate_id": candidate["candidate_id"]}
    try:
        resource = registry.register_resource("package", locator, candidate_id=candidate["candidate_id"], identity=resource_identity)
    except IdentityConflictError:
        resource = registry.find_resource(deterministic_identity_key(resource_identity, key_type="resource"))
    return {
        "component_ref": subject_id,
        "candidate_ref": {"candidate_id": candidate["candidate_id"], "candidate_key": candidate["candidate_key"]},
        "resource_ref": {"resource_id": resource["resource_id"], "resource_key": resource["resource_key"]},
    }


def _artifact_candidate_ref(registry: Any, record: Mapping[str, Any]) -> str | None:
    component = record.get("component") if isinstance(record.get("component"), Mapping) else record
    identity = {
        key: component[key]
        for key in ("ecosystem", "namespace", "name", "version", "purl")
        if component.get(key) is not None
    }
    if not identity:
        return None
    display_name = str(identity.get("name", "artifact"))
    try:
        candidate = registry.register_candidate("artifact", display_name, identity=identity)
    except IdentityConflictError:
        candidate = registry.find_candidate(deterministic_identity_key(identity, key_type="candidate"))
    return candidate["candidate_id"]


def _register_discovered_dependency_subjects(registry: Any, dependency_records: Any) -> None:
    """Register local-context subjects without binding them to scanner identities."""

    if not isinstance(dependency_records, Mapping):
        return
    by_ref: dict[str, dict[str, Any]] = {}
    for group in ("declarations", "resolutions", "installation_origins", "components"):
        records = dependency_records.get(group, ())
        if not isinstance(records, (list, tuple)):
            continue
        for record in records:
            if not isinstance(record, Mapping):
                continue
            ref = record.get("dependency_ref", record.get("component_ref"))
            if not isinstance(ref, str) or not ref:
                continue
            identity = {
                key: record[key]
                for key in ("name", "version", "ecosystem", "namespace", "purl", "location")
                if record.get(key) is not None
            }
            if identity:
                current = by_ref.setdefault(ref, {})
                for key, value in identity.items():
                    if key in current and current[key] != value:
                        raise IdentityConflictError(f"discovered subject identity conflicts for {ref}: {key}")
                    current[key] = value
    for ref, identity in by_ref.items():
        try:
            existing = registry.subject(ref)
        except UnknownIdentityError:
            registry.register_subject("component", identity, subject_id=ref, display_name=str(identity.get("name", ref)))
            continue
        expected = deterministic_identity_key({"kind": "component", **identity}, key_type="candidate")
        if existing.get("subject_kind") != "component" or existing.get("identity_key") != expected:
            raise IdentityConflictError(f"discovered subject identity conflicts for {ref}")


def _lineage_from_source(
    source: Mapping[str, Any],
    *,
    request_id: str,
    observed_at: str,
    provider_name: str,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]] | None:
    nested = source.get("source_identity") if isinstance(source.get("source_identity"), Mapping) else source
    source_id = nested.get("source_identity_id")
    acquisition_id = source.get("acquisition_event_id") or (source.get("acquisition_event") or {}).get("acquisition_event_id")
    snapshot_id = source.get("snapshot_identity_id") or (source.get("snapshot_identity") or {}).get("snapshot_identity_id")
    content_id = source.get("content_identity_id") or (source.get("content_identity") or {}).get("content_identity_id")
    if not all(isinstance(item, str) and item for item in (source_id, acquisition_id, snapshot_id, content_id)):
        return None
    locator_raw = nested.get("locator", source.get("locator", source.get("source")))
    if isinstance(locator_raw, str):
        locator = {"kind": "uri" if "://" in locator_raw else "file_path", "value": locator_raw}
    elif isinstance(locator_raw, Mapping):
        locator = dict(locator_raw)
    else:
        return None
    digest = source.get("content_sha256")
    if isinstance(digest, str) and digest.startswith("sha256:"):
        digest = digest[7:]
    if not isinstance(digest, str) or len(digest) != 64:
        # A source descriptor is not downloaded content.  Refuse to invent a
        # content digest when the acquisition module did not provide one.
        return None
    size_bytes = source.get("size_bytes")
    if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
        return None
    source_record = {
        "source_identity_id": source_id,
        "source_key": deterministic_hash_key({"authority": nested.get("authority", provider_name), "locator": locator}, key_type="source"),
        "source_type": nested.get("source_type", "local_file" if locator["kind"] == "file_path" else "registry"),
        "authority": nested.get("authority", provider_name),
        "locator": locator,
        "trust": nested.get("trust", "unknown"),
        "provider_name": provider_name,
        "provider_version": "0.1.0",
    }
    acquisition_record = {
        "acquisition_event_id": acquisition_id,
        "request_id": request_id,
        "source_identity_id": source_id,
        "method": "download" if locator["kind"] == "uri" else "read",
        "started_at": observed_at,
        "completed_at": observed_at,
        "status": "succeeded",
        "attempt": 1,
        "transport": "http" if locator["kind"] == "uri" else "filesystem",
    }
    content_record = {
        "content_identity_id": content_id,
        "content_key": deterministic_hash_key({"sha256": digest}, key_type="content"),
        "digest": {"algorithm": "sha256", "encoding": "hex", "value": digest},
        "byte_length": size_bytes,
        "media_type": source.get("media_type", "application/octet-stream"),
        "representation": "raw",
    }
    snapshot_record = {
        "snapshot_identity_id": snapshot_id,
        "snapshot_key": deterministic_hash_key({"acquisition": acquisition_id, "content": content_id}, key_type="snapshot"),
        "acquisition_event_id": acquisition_id,
        "content_identity_id": content_id,
        "captured_at": observed_at,
        "snapshot_type": "raw",
    }
    return source_record, acquisition_record, content_record, snapshot_record


def _lineage_from_provenance(
    provenance: Mapping[str, Any],
    *,
    request_id: str,
    observed_at: str,
    provider_name: str,
    source_lookup: Mapping[str, Mapping[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]] | None:
    source_id = provenance.get("source_identity_id")
    if not isinstance(source_id, str):
        return None
    source = source_lookup.get(source_id)
    if source is None:
        locator = provenance.get("locator")
        source = {"source_identity_id": source_id, "locator": locator, "authority": provider_name}
    return _lineage_from_source(
        {
            **source,
            "acquisition_event_id": provenance.get("acquisition_event_id"),
            "snapshot_identity_id": provenance.get("snapshot_identity_id"),
            "content_identity_id": provenance.get("content_identity_id"),
        },
        request_id=request_id,
        observed_at=observed_at,
        provider_name=provider_name,
    )


def _materialize_record_lineage(
    records: Sequence[Mapping[str, Any]],
    source_entries: Sequence[Mapping[str, Any]],
    *,
    request_id: str,
    observed_at: str,
    provider_name: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Materialize lineage for provider records whose acquisition module only
    exposes a compact source descriptor.  It never changes the record itself.
    """

    sources: list[dict[str, Any]] = []
    acquisitions: list[dict[str, Any]] = []
    contents: list[dict[str, Any]] = []
    snapshots: list[dict[str, Any]] = []
    references: list[dict[str, Any]] = []
    by_locator = {str(item.get("source", item.get("value", ""))): item for item in source_entries if isinstance(item, Mapping)}
    for record in records:
        provenance = record.get("provenance")
        if not isinstance(provenance, Mapping):
            continue
        locator = provenance.get("locator")
        locator_value = locator.get("value") if isinstance(locator, Mapping) else None
        source = by_locator.get(str(locator_value)) if locator_value else None
        if source is None and locator_value:
            source = next((item for item in source_entries if str(item.get("source", item.get("value", ""))) == str(locator_value)), None)
        source = dict(source or {})
        source.update({
            "source_identity_id": provenance.get("source_identity_id"),
            "acquisition_event_id": provenance.get("acquisition_event_id"),
            "snapshot_identity_id": provenance.get("snapshot_identity_id"),
            "content_identity_id": provenance.get("content_identity_id"),
        })
        lineage = _lineage_from_source(source, request_id=request_id, observed_at=provenance.get("observed_at", observed_at), provider_name=provider_name)
        if lineage is None:
            lineage = _lineage_from_provenance(provenance, request_id=request_id, observed_at=observed_at, provider_name=provider_name, source_lookup={})
        if lineage:
            sources.append(lineage[0]); acquisitions.append(lineage[1]); contents.append(lineage[2]); snapshots.append(lineage[3])
            evidence_ids = record.get("evidence_reference_ids", record.get("evidence_references", ()))
            if isinstance(evidence_ids, str):
                evidence_ids = (evidence_ids,)
            if not isinstance(evidence_ids, (list, tuple)) or not evidence_ids:
                evidence_ids = (_uuid({"evidence": lineage[1]["acquisition_event_id"], "locator": lineage[0]["locator"]}),)
            for evidence_id in evidence_ids:
                references.append({
                    "evidence_reference_id": evidence_id,
                    "source_identity_id": lineage[0]["source_identity_id"],
                    "acquisition_event_id": lineage[1]["acquisition_event_id"],
                    "snapshot_identity_id": lineage[3]["snapshot_identity_id"],
                    "content_identity_id": lineage[2]["content_identity_id"],
                    "locator": deepcopy(lineage[0]["locator"]),
                })
    return sources, acquisitions, contents, snapshots, references


def _artifact_lineage(
    record: Mapping[str, Any],
    *,
    request_id: str,
    observed_at: str,
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Create independent lineage for bytes acquired by the artifact module."""

    locator_value = record.get("local_path", record.get("artifact_url", record.get("url")))
    if not isinstance(locator_value, str) or not locator_value:
        return None
    locator = {
        "kind": "uri" if "://" in locator_value else "file_path",
        "value": locator_value,
    }
    digest = record.get("content_sha256", record.get("local_sha256"))
    if not isinstance(digest, str) or len(digest.removeprefix("sha256:")) != 64:
        return None
    digest = digest.removeprefix("sha256:")
    source_id = _uuid({"artifact_source": locator})
    acquisition_id = _uuid({"artifact_acquisition": request_id, "source": source_id, "content": digest})
    content_id = _uuid({"artifact_content": digest})
    snapshot_id = _uuid({"artifact_snapshot": acquisition_id, "content": content_id})
    evidence_id = _uuid({"artifact_evidence": snapshot_id, "locator": locator})
    provenance = {
        "source_identity_id": source_id,
        "acquisition_event_id": acquisition_id,
        "snapshot_identity_id": snapshot_id,
        "content_identity_id": content_id,
        "locator": locator,
        "observed_at": observed_at,
        "evidence_reference_ids": [evidence_id],
    }
    source = {
        "source_identity_id": source_id,
        "authority": "artifact-acquisition",
        "source_type": "local_file" if locator["kind"] == "file_path" else "registry",
        "locator": locator,
        "trust": "unknown",
        "content_sha256": digest,
        "size_bytes": record.get("size_bytes", 0),
        "media_type": record.get("media_type", "application/octet-stream"),
        "acquisition_event_id": acquisition_id,
        "snapshot_identity_id": snapshot_id,
        "content_identity_id": content_id,
        "evidence_reference_id": evidence_id,
    }
    return provenance, source


def run_acquisition(
    *,
    request_id: str,
    target_image: Mapping[str, Any],
    trivy_report: Mapping[str, Any],
    finding_selection: Any,
    supporting_evidence: Mapping[str, Any],
    collection_policy: Mapping[str, Any],
    resource_limits: Any,
    identity_registry: Any,
    base_provenance: Mapping[str, Any],
    base_evidence_reference_id: str,
) -> AcquisitionRuntimeResult:
    """Run explicitly enabled acquisition paths and return provider inputs."""

    policy = _mapping(collection_policy.get("acquisition", collection_policy.get("acquisition_policy", {})))
    if policy.get("enabled") is False:
        return AcquisitionRuntimeResult(deepcopy(dict(supporting_evidence)))
    support = deepcopy(dict(supporting_evidence))
    sources: list[Mapping[str, Any]] = []
    acquisitions: list[Mapping[str, Any]] = []
    contents: list[Mapping[str, Any]] = []
    snapshots: list[Mapping[str, Any]] = []
    references: list[Mapping[str, Any]] = []
    errors: list[Mapping[str, Any]] = []
    warnings: list[Mapping[str, Any]] = []
    gaps: list[Mapping[str, Any]] = []
    statuses: dict[str, str] = {}
    acquisition_provenance = {"observed_at": base_provenance.get("observed_at", "1970-01-01T00:00:00Z")}

    def merge_lineage(result: Any, provider_name: str) -> None:
        raw = _result_mapping(result)
        if raw.get("status"):
            statuses[provider_name] = str(raw["status"])
        for key, target in (("errors", errors), ("warnings", warnings), ("gaps", gaps)):
            value = raw.get(key, ())
            if isinstance(value, (list, tuple)):
                target.extend(item for item in value if isinstance(item, Mapping))
        for source in raw.get("sources", ()) if isinstance(raw.get("sources"), (list, tuple)) else ():
            if not isinstance(source, Mapping):
                continue
            lineage = _lineage_from_source(source, request_id=request_id, observed_at=base_provenance.get("observed_at", "1970-01-01T00:00:00Z"), provider_name=provider_name)
            if lineage:
                sources.append(lineage[0]); acquisitions.append(lineage[1]); contents.append(lineage[2]); snapshots.append(lineage[3])
                locator = lineage[0]["locator"]
                references.append({"evidence_reference_id": source.get("evidence_reference_id", _uuid({"evidence": lineage[1]["acquisition_event_id"], "locator": locator})), "source_identity_id": lineage[0]["source_identity_id"], "acquisition_event_id": lineage[1]["acquisition_event_id"], "snapshot_identity_id": lineage[3]["snapshot_identity_id"], "content_identity_id": lineage[2]["content_identity_id"], "locator": locator})
        for key, target in (("source_identity", sources), ("acquisition_event", acquisitions), ("content_identity", contents), ("snapshot_identity", snapshots)):
            value = raw.get(key)
            if isinstance(value, Mapping):
                target.append(deepcopy(dict(value)))
        for item in raw.get("evidence_references", ()) if isinstance(raw.get("evidence_references"), (list, tuple)) else ():
            if isinstance(item, Mapping):
                references.append(deepcopy(dict(item)))

    def materialize_records(records: Sequence[Mapping[str, Any]], source_entries: Sequence[Mapping[str, Any]], provider_name: str) -> None:
        lineage = _materialize_record_lineage(records, source_entries, request_id=request_id, observed_at=base_provenance.get("observed_at", "1970-01-01T00:00:00Z"), provider_name=provider_name)
        sources.extend(lineage[0]); acquisitions.extend(lineage[1]); contents.extend(lineage[2]); snapshots.extend(lineage[3]); references.extend(lineage[4])

    components = _iter_trivy_components(trivy_report, limit=max(1, getattr(resource_limits, "max_candidates", 128)))
    component_records, component_refs = _component_records(identity_registry, components, base_provenance, base_evidence_reference_id)
    if component_records:
        support.setdefault("component_records", []).extend(component_records)

    # Bind image observations only when the report contains the scanner fields.
    image_observations: list[dict[str, Any]] = []
    observation_provenance = {
        key: base_provenance[key]
        for key in (
            "source_identity_id",
            "acquisition_event_id",
            "snapshot_identity_id",
            "content_identity_id",
        )
        if key in base_provenance
    }
    artifact_name = trivy_report.get("ArtifactName")
    artifact_id = trivy_report.get("ArtifactID")
    if isinstance(artifact_name, str) and artifact_name:
        image_observations.append({"predicate": "target.image.reference", "value": {"value_type": "string", "value": artifact_name}, "status": "OBSERVED", "observed_at": base_provenance.get("observed_at"), "provenance": {**observation_provenance, "locator": {"kind": "json_pointer", "value": "/ArtifactName"}}, "evidence_references": [base_evidence_reference_id], "observation_id": _uuid({"image": "reference", "request": request_id, "value": artifact_name})})
    if isinstance(artifact_id, str) and artifact_id:
        image_observations.append({"predicate": "target.image.digest", "value": {"value_type": "digest", "value": {"algorithm": "sha256", "encoding": "hex", "value": artifact_id.removeprefix("sha256:")}}, "status": "OBSERVED", "observed_at": base_provenance.get("observed_at"), "provenance": {**observation_provenance, "locator": {"kind": "json_pointer", "value": "/ArtifactID"}}, "evidence_references": [base_evidence_reference_id], "identity_kind": "trivy_artifact_id", "observation_id": _uuid({"image": "digest", "request": request_id, "value": artifact_id})})
    if image_observations:
        support["image_observations"] = image_observations

    roots = policy.get("local_context_roots", policy.get("allowed_local_roots", policy.get("local_roots", ())))
    if roots:
        local = acquire_local_context(roots, policy={"allowed_roots": roots, **_mapping(policy.get("local_context"))}, provenance=acquisition_provenance, observed_at=base_provenance.get("observed_at", "1970-01-01T00:00:00Z"))
        merge_lineage(local, "local-context")
        inputs = _mapping(local.to_mapping().get("provider_inputs"))
        local_source_entries = _records(local.to_mapping().get("sources"))
        local_records: list[Mapping[str, Any]] = []
        for value in inputs.values():
            if isinstance(value, Mapping):
                for rows in value.values():
                    local_records.extend(_records(rows))
        materialize_records(local_records, local_source_entries, "local-context")
        for group, aliases in (("dependency_graph", "dependency_records"), ("build_context", "build_context"), ("runtime_observation", "runtime_observation"), ("package_context", "package_records")):
            value = inputs.get(group)
            if isinstance(value, Mapping) and value:
                support[aliases] = deepcopy(dict(value)) if group != "package_context" else _records(value.get("package_evidence"))
        _register_discovered_dependency_subjects(identity_registry, support.get("dependency_records"))
        package_records = _records(support.get("package_records"))
        if package_records:
            for item in component_refs:
                component = item["component"]
                matching = [
                    record for record in package_records
                    if record.get("name") == component.get("name")
                ]
                if not matching:
                    continue
                refs = _identity_refs(identity_registry, component, item["subject"]["subject_id"])
                enriched = []
                for record in matching[:1]:
                    enriched.append({
                        **record,
                        "component_ref": refs["component_ref"],
                        "candidate_ref": refs["candidate_ref"]["candidate_id"],
                        "resource_ref": refs["resource_ref"]["resource_id"],
                    })
                support["package_records"] = enriched
                break
            else:
                # A package database without a scanner-correlated package is
                # an explicit gap, not a provider task with invalid identity.
                support["package_records"] = []

    # Package acquisition is opt-in through a configured root or metadata source.
    package_root = policy.get("package_rootfs", policy.get("rootfs_roots"))
    package_options = _mapping(policy.get("package"))
    package_meta = policy.get("package_candidate_metadata", policy.get("candidate_metadata_urls", ()))
    repository_urls, repository_paths = _debian_repository_metadata(policy, target_image)
    repository_gap = ()
    if repository_urls or repository_paths:
        package_meta = tuple(package_meta or ()) + repository_urls + repository_paths
    elif isinstance(policy.get("debian_repository_metadata"), Mapping):
        _, repository_gap = _debian_repository_metadata(policy, target_image)
        gaps.extend({"predicate": "package.available_version", "subject_type": "candidate", "reason": reason} for reason in repository_gap)
    if not package_meta:
        package_meta = package_options.get("candidate_metadata_urls", package_options.get("candidate_metadata_paths", ()))
    fixed_versions = _selected_fixed_versions(trivy_report, finding_selection)
    if package_root or package_meta:
        for item in component_refs[: max(1, getattr(resource_limits, "max_candidates", 1))]:
            component = item["component"]
            refs = _identity_refs(identity_registry, component, item["subject"]["subject_id"])
            candidate_refs = _identity_refs(identity_registry, component, item["subject"]["subject_id"], fixed_versions.get(component.get("name")))
            package_name = component.get("name")
            package_manager = {
                "debian": "dpkg", "deb": "dpkg", "dpkg": "dpkg",
                "alpine": "apk", "apk": "apk",
                "redhat": "rpm", "rpm": "rpm", "fedora": "rpm",
            }.get(str(component.get("ecosystem", "")).casefold())
            package_policy = dict(_mapping(policy.get("package")))
            if package_root:
                package_policy.setdefault("allowed_roots", (package_root,) if isinstance(package_root, str) else tuple(package_root))
            if repository_urls:
                package_policy.setdefault("allowed_http_hosts", tuple(_mapping(policy.get("debian_repository_metadata")).get("allowed_http_hosts", ())))
            if getattr(resource_limits, "max_network_requests", 0) > 0:
                package_policy.setdefault("max_network_requests", getattr(resource_limits, "max_network_requests"))
                package_policy.setdefault("max_download_bytes", max(1, getattr(resource_limits, "max_download_bytes", 0)))
            elif repository_urls:
                gaps.append({"predicate": "package.available_version", "subject_type": "candidate", "reason": "network acquisition is disabled by resource limits"})
                continue
            package = acquire_package_evidence({"package_name": package_name, "package_manager": package_manager, "rootfs": str(package_root) if isinstance(package_root, str) else None, "candidate_metadata_paths": package_meta, "candidate_version": fixed_versions.get(package_name), "identity_refs": refs, "provenance": acquisition_provenance, "observed_at": base_provenance.get("observed_at", "1970-01-01T00:00:00Z")}, policy=package_policy)
            availability_records = _records(package.get("availability"))
            for record in availability_records:
                version = record.get("available_version")
                refs_for_version = _identity_refs(identity_registry, component, item["subject"]["subject_id"], version) if isinstance(version, str) else candidate_refs
                record["candidate_ref"] = refs_for_version["candidate_ref"]["candidate_id"]
                record["resource_ref"] = refs_for_version["resource_ref"]["resource_id"]
            package["availability"] = availability_records
            merge_lineage(package, "package-acquisition")
            materialize_records(_records(package.get("package_context")) + _records(package.get("availability")), _records(package.get("sources")), "package-acquisition")
            support.setdefault("package_records", []).extend(_records(package.get("package_context")))
            support.setdefault("availability", []).extend(_records(package.get("availability")))
            break

    maven_root = policy.get("maven_rootfs_roots", policy.get("rootfs_roots"))
    maven_repos = policy.get("maven_repositories", policy.get("repository_urls", ()))
    if maven_root or maven_repos:
        for item in component_refs:
            component = item["component"]
            if str(component.get("ecosystem", "")).casefold() not in {"maven", "java", "jar", "gradle"} and not str(component.get("purl", "")).startswith("pkg:maven/"):
                continue
            refs = {"component_ref": item["subject"]["subject_id"]}
            purl_ecosystem, namespace, name = _purl_parts(component.get("purl"))
            maven_component = {"component_ref": item["subject"]["subject_id"], "group_id": namespace or component.get("namespace"), "artifact_id": name or component.get("name"), "version": component.get("version"), "purl": component.get("purl")}
            if not maven_component.get("group_id") or not maven_component.get("artifact_id"):
                continue
            maven = acquire_maven(maven_component, rootfs_roots=maven_root, repository_urls=maven_repos, policy=_mapping(policy.get("maven")), provenance=acquisition_provenance, observed_at=base_provenance.get("observed_at"))
            merge_lineage(maven, "maven-acquisition")
            materialize_records(_records(maven.metadata_records) + _records(maven.artifact_records), _records(maven.sources), "maven-acquisition")
            support.setdefault("metadata_records", []).extend(_records(maven.metadata_records))
            support.setdefault("artifact_records", []).extend(_records(maven.artifact_records))

    advisory_files = policy.get("advisory_files", ())
    advisory_urls = policy.get("advisory_urls", ())
    if advisory_files or advisory_urls:
        if isinstance(finding_selection, str):
            cves = [finding_selection]
        elif isinstance(finding_selection, Mapping):
            raw_cves = finding_selection.get("vulnerability_ids", finding_selection.get("cves", finding_selection.get("cve", ())))
            cves = [raw_cves] if isinstance(raw_cves, str) else list(raw_cves or ())
        else:
            cves = list(finding_selection or ()) if isinstance(finding_selection, (list, tuple)) else []
        advisory = acquire_advisories(vulnerability_references=cves, local_files=advisory_files, http_endpoints=advisory_urls, policy=_mapping(policy.get("advisory")), observed_at=base_provenance.get("observed_at"), request_id=request_id)
        merge_lineage(advisory, "advisory-acquisition")
        materialize_records(_records(advisory.advisories), _records(advisory.sources), "advisory-acquisition")
        support.setdefault("advisories", []).extend(_records(advisory.advisories))

    artifact_candidates = policy.get("artifact_candidates", ())
    if artifact_candidates:
        artifact = acquire_artifacts(artifact_candidates, local_roots=policy.get("artifact_roots", policy.get("local_context_roots", ())), allowed_http_hosts=policy.get("artifact_http_hosts", ()), limits=_mapping(policy.get("artifact")))
        merge_lineage(artifact, "artifact-acquisition")
        artifact_records = _records(artifact.records)
        artifact_sources: list[dict[str, Any]] = []
        for record in artifact_records:
            if isinstance(record.get("provenance"), Mapping):
                continue
            lineage = _artifact_lineage(record, request_id=request_id, observed_at=base_provenance.get("observed_at", "1970-01-01T00:00:00Z"))
            if lineage is None:
                continue
            provenance, source = lineage
            record["provenance"] = provenance
            record["evidence_reference_ids"] = list(provenance["evidence_reference_ids"])
            candidate_ref = _artifact_candidate_ref(identity_registry, record)
            if candidate_ref is not None:
                record["identity_role"] = "candidate"
                record["candidate_id"] = candidate_ref
            artifact_sources.append(source)
        materialize_records(artifact_records, artifact_sources + _records(artifact.to_mapping().get("sources")), "artifact-acquisition")
        support.setdefault("artifact_records", []).extend(artifact_records)

    docker_config = policy.get("docker")
    if isinstance(docker_config, Mapping) and docker_config.get("enabled") is True:
        reference = target_image.get("reference", target_image.get("requested_reference"))
        if isinstance(reference, str) and reference:
            docker = DockerAcquisition(endpoint=docker_config.get("endpoint"), limits=resource_limits, allowed_endpoints=tuple(docker_config.get("allowed_endpoints", ())), allowed_hosts=tuple(docker_config.get("allowed_hosts", ("localhost", "127.0.0.1", "::1"))))
            docker_result = docker.collect(reference, trivy_artifact_id=artifact_id if isinstance(artifact_id, str) else None, identity_expectations=docker_config.get("identity_expectations"), request_id=request_id, provenance=acquisition_provenance)
            merge_lineage(docker_result, "docker-acquisition")
            support.update(docker_result.to_provider_inputs())

    return AcquisitionRuntimeResult(
        support,
        _unique_records(sources, "source_identity_id"),
        _unique_records(acquisitions, "acquisition_event_id"),
        _unique_records(contents, "content_identity_id"),
        _unique_records(snapshots, "snapshot_identity_id"),
        _unique_records(references, "evidence_reference_id"),
        tuple(errors), tuple(warnings), tuple(gaps), dict(statuses),
    )


__all__ = ["AcquisitionRuntimeResult", "run_acquisition"]
