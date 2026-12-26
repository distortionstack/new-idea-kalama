"""Bounded, read-only Maven evidence acquisition.

This module deliberately stops at acquisition.  It does not resolve a graph,
merge identities, execute Java/Maven content, or change the frozen provider
contracts.  Its two provider-facing projections are ``metadata_records`` for
``maven-registry-metadata`` and ``artifact_records`` for ``artifact-inspection``.
"""

from __future__ import annotations

import hashlib
import io
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID
from xml.etree import ElementTree

from standalone_evidence_collector.serialization.canonical import canonical_bytes


MAVEN_METADATA_NAME = "maven-metadata.xml"
DEFAULT_REPOSITORY = "https://repo1.maven.org/maven2/"
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+\-]*$")
_HOST_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")


class MavenAcquisitionError(ValueError):
    """Invalid acquisition input or a bounded acquisition failure."""

    def __init__(self, code: str, message: str, *, source: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.source = source


@dataclass(frozen=True, slots=True)
class MavenAcquisitionPolicy:
    """Explicit limits and trust boundaries for one Maven acquisition."""

    allow_network: bool = False
    allow_download: bool = False
    allowed_repository_hosts: tuple[str, ...] = ()
    max_metadata_bytes: int = 1 * 1024 * 1024
    max_pom_bytes: int = 4 * 1024 * 1024
    max_artifact_bytes: int = 32 * 1024 * 1024
    max_versions: int = 128
    max_network_requests: int = 8
    max_download_bytes: int = 32 * 1024 * 1024
    max_local_files: int = 64
    timeout_seconds: int = 5

    def __post_init__(self) -> None:
        for name in (
            "max_metadata_bytes",
            "max_pom_bytes",
            "max_artifact_bytes",
            "max_versions",
            "max_network_requests",
            "max_download_bytes",
            "max_local_files",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if not isinstance(self.timeout_seconds, int) or isinstance(self.timeout_seconds, bool) or self.timeout_seconds < 1:
            raise ValueError("timeout_seconds must be a positive integer")
        hosts = tuple(str(host).strip().casefold() for host in self.allowed_repository_hosts if str(host).strip())
        if len(hosts) != len(set(hosts)):
            raise ValueError("allowed_repository_hosts must not contain duplicates")
        if any(not _HOST_RE.fullmatch(host) for host in hosts):
            raise ValueError("allowed_repository_hosts contains an invalid host")
        object.__setattr__(self, "allowed_repository_hosts", hosts)

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | None) -> "MavenAcquisitionPolicy":
        if value is None:
            return cls()
        if not isinstance(value, Mapping):
            raise TypeError("Maven acquisition policy must be a mapping")
        aliases = {
            "allowed_hosts": "allowed_repository_hosts",
            "network_enabled": "allow_network",
            "allow_remote_metadata": "allow_network",
            "max_bytes": "max_artifact_bytes",
            "max_snapshot_bytes": "max_pom_bytes",
        }
        values: dict[str, Any] = {}
        fields = set(cls.__dataclass_fields__)
        for key, item in value.items():
            target = aliases.get(key, key)
            if target in fields:
                values[target] = item
        hosts = values.get("allowed_repository_hosts", ())
        if isinstance(hosts, str):
            hosts = (hosts,)
        elif not isinstance(hosts, (list, tuple)):
            raise TypeError("allowed_repository_hosts must be a string or sequence")
        values["allowed_repository_hosts"] = tuple(hosts)
        return cls(**values)


@dataclass(frozen=True, slots=True)
class MavenAcquisitionResult:
    """Acquisition output and provider-compatible projections."""

    status: str
    component: Mapping[str, Any]
    metadata_records: tuple[Mapping[str, Any], ...] = ()
    artifact_records: tuple[Mapping[str, Any], ...] = ()
    candidate_versions: tuple[str, ...] = ()
    sources: tuple[Mapping[str, Any], ...] = ()
    warnings: tuple[Mapping[str, Any], ...] = ()
    errors: tuple[Mapping[str, Any], ...] = ()
    resource_usage: Mapping[str, int] = field(default_factory=dict)
    declared_version: str | None = None
    resolved_version: str | None = None

    def to_metadata_inputs(self) -> dict[str, Any]:
        return {
            "metadata_records": [dict(item) for item in self.metadata_records],
            "resource_usage": dict(self.resource_usage),
        }

    def to_artifact_inputs(self) -> dict[str, Any]:
        return {
            "artifact_records": [dict(item) for item in self.artifact_records],
            "resource_usage": dict(self.resource_usage),
            "input_transport": "local",
        }

    # Names used by callers that treat acquisition as a provider input source.
    as_maven_registry_inputs = to_metadata_inputs
    as_artifact_inspection_inputs = to_artifact_inputs


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req: Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise MavenAcquisitionError("REDIRECT_BLOCKED", "repository redirects are not permitted", source=newurl)


@dataclass
class _Run:
    policy: MavenAcquisitionPolicy
    usage: dict[str, int] = field(default_factory=lambda: {
        "network_requests": 0,
        "download_bytes": 0,
        "snapshot_bytes": 0,
        "candidates": 0,
        "candidate_expansions": 0,
    })

    def consume(self, resource: str, amount: int = 1, *, download: bool = False) -> None:
        if amount < 0:
            raise MavenAcquisitionError("INVALID_LIMIT", f"{resource} amount must be non-negative")
        limit_name = {
            "network_requests": "max_network_requests",
            "download_bytes": "max_download_bytes",
            "candidates": "max_versions",
            "candidate_expansions": "max_versions",
        }.get(resource)
        if limit_name and self.usage[resource] + amount > getattr(self.policy, limit_name):
            raise MavenAcquisitionError("LIMIT_EXCEEDED", f"{resource} limit exceeded")
        if resource == "download_bytes" and download and self.usage[resource] + amount > self.policy.max_download_bytes:
            raise MavenAcquisitionError("LIMIT_EXCEEDED", "download_bytes limit exceeded")
        if resource == "snapshot_bytes" and self.usage[resource] + amount > max(
            self.policy.max_metadata_bytes,
            self.policy.max_pom_bytes,
            self.policy.max_artifact_bytes,
        ):
            raise MavenAcquisitionError("LIMIT_EXCEEDED", "snapshot_bytes limit exceeded")
        self.usage[resource] += amount


def _uuid(seed: Any) -> str:
    digest = bytearray(hashlib.sha256(canonical_bytes({"acquisition": "maven", "seed": seed})).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(digest)))


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _now(value: str | None) -> str:
    if value is not None:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return value
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise MavenAcquisitionError("INVALID_REQUEST", f"{field} must be a non-empty string")
    return value.strip()


def _version(value: Any, field: str) -> str:
    value = _text(value, field)
    if not _VERSION_RE.fullmatch(value) or "/" in value or "\\" in value:
        raise MavenAcquisitionError("INVALID_REQUEST", f"{field} is not a safe Maven version")
    return value


def _coordinate(component: Mapping[str, Any] | str) -> dict[str, Any]:
    if isinstance(component, str):
        parts = component.split(":")
        if len(parts) not in (2, 3):
            raise MavenAcquisitionError("INVALID_REQUEST", "Maven coordinate must be group:artifact[:version]")
        component = {"group_id": parts[0], "artifact_id": parts[1]}
        if len(parts) == 3:
            component["version"] = parts[2]
    if not isinstance(component, Mapping):
        raise TypeError("component must be a mapping or Maven coordinate")
    group_id = _text(component.get("group_id", component.get("namespace")), "component.group_id")
    artifact_id = _text(component.get("artifact_id", component.get("name")), "component.artifact_id")
    if any(part in {".", ".."} or "/" in part or "\\" in part for part in group_id.split(".") + [artifact_id]):
        raise MavenAcquisitionError("INVALID_REQUEST", "Maven coordinates contain an unsafe path component")
    result = dict(component)
    result.update({"group_id": group_id, "artifact_id": artifact_id})
    version = component.get("version", component.get("resolved_version"))
    if version is not None and not (isinstance(version, str) and version.startswith("${")):
        result["version"] = _version(version, "component.version")
    if "component_ref" in result and result["component_ref"] is not None:
        _text(result["component_ref"], "component.component_ref")
    return result


def _local_roots(values: Sequence[str | Path] | str | Path | None) -> tuple[Path, ...]:
    if values is None:
        return ()
    if isinstance(values, (str, Path)):
        values = (values,)
    if not isinstance(values, (list, tuple)):
        raise TypeError("local repository roots must be a path or sequence")
    roots: list[Path] = []
    for value in values:
        path = Path(value).expanduser().resolve()
        if path not in roots:
            roots.append(path)
    return tuple(roots)


def _repository_candidates(root: Path) -> tuple[Path, ...]:
    if root.name == "repository":
        values = (root,)
    else:
        values = (
            root,
            root / ".m2" / "repository",
            root / "root" / ".m2" / "repository",
            root / "home" / "root" / ".m2" / "repository",
        )
    return tuple(dict.fromkeys(item for item in values if item.is_dir()))


def _safe_file(root: Path, path: Path) -> Path | None:
    try:
        resolved_root = root.resolve()
        resolved_path = path.resolve()
        resolved_path.relative_to(resolved_root)
    except (OSError, ValueError):
        return None
    return resolved_path if resolved_path.is_file() else None


def _xml(data: bytes, *, kind: str) -> ElementTree.Element:
    lowered = data[:4096].lower()
    if b"<!doctype" in lowered or b"<!entity" in lowered:
        raise MavenAcquisitionError("PARSE_FAILED", f"{kind} contains blocked DTD/entity content")
    try:
        return ElementTree.fromstring(data)
    except ElementTree.ParseError as exc:
        raise MavenAcquisitionError("PARSE_FAILED", f"malformed {kind}: {exc}") from exc


def _tag(element: ElementTree.Element) -> str:
    return element.tag.rsplit("}", 1)[-1]


def _children(element: ElementTree.Element, name: str) -> list[ElementTree.Element]:
    return [item for item in element.iter() if _tag(item) == name]


def _metadata(data: bytes, policy: MavenAcquisitionPolicy) -> tuple[tuple[str, ...], str | None, str | None]:
    if len(data) > policy.max_metadata_bytes:
        raise MavenAcquisitionError("LIMIT_EXCEEDED", "maven metadata exceeds max_metadata_bytes")
    root = _xml(data, kind="maven metadata")
    versions = []
    for item in _children(root, "version"):
        if item.text:
            versions.append(_version(item.text, "metadata.version"))
    versions = list(dict.fromkeys(versions))
    if len(versions) > policy.max_versions:
        raise MavenAcquisitionError("LIMIT_EXCEEDED", "metadata versions exceed max_versions")
    release = next((item.text.strip() for item in _children(root, "release") if item.text and item.text.strip()), None)
    latest = next((item.text.strip() for item in _children(root, "latest") if item.text and item.text.strip()), None)
    if release is not None:
        _version(release, "metadata.release")
    if latest is not None:
        _version(latest, "metadata.latest")
    return tuple(versions), release, latest


def _pom(data: bytes, policy: MavenAcquisitionPolicy) -> dict[str, str]:
    if len(data) > policy.max_pom_bytes:
        raise MavenAcquisitionError("LIMIT_EXCEEDED", "POM exceeds max_pom_bytes")
    root = _xml(data, kind="POM")
    values: dict[str, str] = {}
    for child in list(root):
        name = _tag(child)
        if name in {"groupId", "artifactId", "version", "packaging", "url"} and child.text:
            values[name] = child.text.strip()
    return values


def _lineage(
    *,
    source_kind: str,
    source_locator: str,
    data: bytes,
    observed_at: str,
    supplied: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    supplied = dict(supplied or {})
    content_sha256 = _sha256(data)
    source_id = supplied.get("source_identity_id") or _uuid({"kind": source_kind, "locator": source_locator})
    acquisition_id = supplied.get("acquisition_event_id") or _uuid({"source": source_id, "observed_at": observed_at, "mode": source_kind})
    snapshot_id = supplied.get("snapshot_identity_id") or _uuid({"source": source_id, "content": content_sha256})
    content_id = supplied.get("content_identity_id") or _uuid({"sha256": content_sha256})
    evidence_id = (supplied.get("evidence_reference_ids") or [_uuid({"content": content_id, "locator": source_locator})])[0]
    provenance = {
        "source_identity_id": source_id,
        "acquisition_event_id": acquisition_id,
        "snapshot_identity_id": snapshot_id,
        "content_identity_id": content_id,
        "locator": {"kind": "file_path" if source_kind == "local_maven_repository" else "uri", "value": source_locator},
        "observed_at": observed_at,
    }
    source = {
        "source_identity_id": source_id,
        "kind": source_kind,
        "locator": source_locator,
        "acquisition_event_id": acquisition_id,
        "snapshot_identity_id": snapshot_id,
        "content_identity_id": content_id,
        "content_sha256": content_sha256,
        "size_bytes": len(data),
        "read_only": True,
        "executed": False,
    }
    return {**provenance, "evidence_reference_ids": [evidence_id]}, source


def _record(
    component: Mapping[str, Any],
    repository: str,
    version: str | None,
    artifact_url: str | None,
    version_available: bool | None,
    package_available: bool | None,
    provenance: Mapping[str, Any],
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "component_ref": component.get("component_ref"),
        "repository": {"url": repository, "distribution": "maven", "channel": "release"},
        "version_metadata": {},
        "candidate_availability": {},
        "observed_at": provenance["observed_at"],
        "provenance": dict(provenance),
        "evidence_reference_ids": list(provenance["evidence_reference_ids"]),
    }
    if version is not None:
        record["version_metadata"]["available_version"] = version
    if artifact_url is not None:
        record["version_metadata"]["artifact_url"] = artifact_url
    if version_available is not None:
        record["candidate_availability"]["version_available"] = version_available
    if package_available is not None:
        record["candidate_availability"]["package_available"] = package_available
    if record["component_ref"] is None:
        record.pop("component_ref")
    return record


class MavenAcquisition:
    """Acquire Maven metadata and bounded artifact evidence from configured sources."""

    def acquire(
        self,
        component: Mapping[str, Any] | str,
        *,
        local_repository_roots: Sequence[str | Path] | str | Path | None = None,
        rootfs_roots: Sequence[str | Path] | str | Path | None = None,
        repository_urls: Sequence[str] | str | None = None,
        policy: MavenAcquisitionPolicy | Mapping[str, Any] | None = None,
        provenance: Mapping[str, Any] | None = None,
        observed_at: str | None = None,
    ) -> MavenAcquisitionResult:
        component_map = _coordinate(component)
        if not component_map.get("component_ref"):
            raise MavenAcquisitionError("IDENTITY_REQUIRED", "Maven acquisition requires an already bound component_ref")
        run = _Run(policy if isinstance(policy, MavenAcquisitionPolicy) else MavenAcquisitionPolicy.from_mapping(policy))
        when = _now(observed_at)
        repo_urls = repository_urls or ()
        if isinstance(repo_urls, str):
            repo_urls = (repo_urls,)
        local_roots = _local_roots(local_repository_roots) + _local_roots(rootfs_roots)
        warnings: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        records: list[Mapping[str, Any]] = []
        artifacts: list[Mapping[str, Any]] = []
        sources: list[Mapping[str, Any]] = []
        candidate_versions: list[str] = []
        declared = component_map.get("declared_version", component_map.get("version"))
        if isinstance(declared, str) and declared.startswith("${"):
            declared = None
        if declared is not None:
            declared = _version(declared, "component.declared_version")

        for root in local_roots:
            if len(sources) >= run.policy.max_local_files:
                errors.append({"code": "LIMIT_EXCEEDED", "message": "max_local_files exceeded", "source": str(root)})
                break
            for repository_root in _repository_candidates(root):
                result = self._local_source(
                    component_map,
                    repository_root,
                    when,
                    provenance,
                    run,
                    declared,
                )
                records.extend(result[0])
                artifacts.extend(result[1])
                candidate_versions.extend(result[2])
                sources.extend(result[3])
                warnings.extend(result[4])
                errors.extend(result[5])
                if records or artifacts:
                    break

        for repository in tuple(repo_urls):
            result = self._remote_source(
                component_map,
                _text(repository, "repository_url"),
                when,
                provenance,
                run,
                declared,
            )
            records.extend(result[0])
            artifacts.extend(result[1])
            candidate_versions.extend(result[2])
            sources.extend(result[3])
            warnings.extend(result[4])
            errors.extend(result[5])

        candidate_versions = list(dict.fromkeys(candidate_versions))[: run.policy.max_versions]
        if records or artifacts:
            status = "PARTIAL" if warnings or errors else "COLLECTED"
        elif errors and any(item.get("code") in {"ALLOWLIST_REJECTED", "NETWORK_DISABLED", "LIMIT_EXCEEDED", "REDIRECT_BLOCKED"} for item in errors):
            status = "BLOCKED"
        elif errors:
            status = "FAILED"
        else:
            status = "UNKNOWN"
            warnings.append({"code": "SOURCE_UNAVAILABLE", "message": "no configured Maven source yielded evidence"})
        resolved = component_map.get("resolved_version")
        if resolved is not None:
            resolved = _version(resolved, "component.resolved_version")
        return MavenAcquisitionResult(
            status=status,
            component=dict(component_map),
            metadata_records=tuple(records),
            artifact_records=tuple(artifacts),
            candidate_versions=tuple(candidate_versions),
            sources=tuple(sources),
            warnings=tuple(warnings),
            errors=tuple(errors),
            resource_usage=dict(run.usage),
            declared_version=declared,
            resolved_version=resolved,
        )

    collect = acquire

    def _local_source(
        self,
        component: Mapping[str, Any],
        repository_root: Path,
        observed_at: str,
        supplied_provenance: Mapping[str, Any] | None,
        run: _Run,
        declared: str | None,
    ) -> tuple[list[Mapping[str, Any]], list[Mapping[str, Any]], list[str], list[Mapping[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
        group_path = str(component["group_id"]).replace(".", "/")
        artifact = component["artifact_id"]
        artifact_dir = repository_root / group_path / artifact
        if not artifact_dir.is_dir():
            return [], [], [], [], [], []
        records: list[Mapping[str, Any]] = []
        artifacts: list[Mapping[str, Any]] = []
        versions: list[str] = []
        sources: list[Mapping[str, Any]] = []
        warnings: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        metadata_path = _safe_file(repository_root, artifact_dir / MAVEN_METADATA_NAME)
        if metadata_path is not None:
            try:
                metadata_bytes = metadata_path.read_bytes()
                run.consume("snapshot_bytes", len(metadata_bytes))
                versions, release, latest = _metadata(metadata_bytes, run.policy)
                lineage, source = _lineage(
                    source_kind="local_maven_repository",
                    source_locator=str(metadata_path),
                    data=metadata_bytes,
                    observed_at=observed_at,
                    supplied=supplied_provenance,
                )
                sources.append(source)
                selected = declared if declared in versions else (release or latest or (versions[-1] if versions else None))
                repo_url = f"file://{repository_root}"
                records.append(_record(component, repo_url, selected, None, selected is not None, None, lineage))
            except MavenAcquisitionError as exc:
                errors.append({"code": exc.code, "message": str(exc), "source": str(metadata_path)})
        else:
            try:
                versions = sorted(
                    _version(item.name, "local version directory")
                    for item in artifact_dir.iterdir()
                    if item.is_dir()
                )[: run.policy.max_versions]
            except OSError as exc:
                errors.append({"code": "SOURCE_UNAVAILABLE", "message": str(exc), "source": str(artifact_dir)})

        selected = declared or (versions[-1] if versions else None)
        if selected is None:
            if not records:
                warnings.append({"code": "UNKNOWN_VALUE", "message": "Maven version is unavailable", "source": str(artifact_dir)})
            return records, artifacts, versions, sources, warnings, errors
        version_dir = artifact_dir / selected
        pom_path = _safe_file(repository_root, version_dir / f"{artifact}-{selected}.pom")
        jar_path = _safe_file(repository_root, version_dir / f"{artifact}-{selected}.jar")
        pom_values: dict[str, str] = {}
        if pom_path is not None:
            try:
                pom_bytes = pom_path.read_bytes()
                run.consume("snapshot_bytes", len(pom_bytes))
                pom_values = _pom(pom_bytes, run.policy)
                lineage, source = _lineage(
                    source_kind="local_maven_repository",
                    source_locator=str(pom_path),
                    data=pom_bytes,
                    observed_at=observed_at,
                    supplied=supplied_provenance,
                )
                sources.append(source)
                artifacts.append(self._artifact_record(component, pom_path.as_uri(), pom_bytes, pom_values, lineage, "pom", run, pom_path))
            except (OSError, MavenAcquisitionError) as exc:
                errors.append({"code": getattr(exc, "code", "SOURCE_UNAVAILABLE"), "message": str(exc), "source": str(pom_path)})
        else:
            warnings.append({"code": "UNKNOWN_VALUE", "message": "Maven POM is unavailable", "source": str(version_dir)})
        package_available = jar_path is not None
        artifact_url = jar_path.as_uri() if jar_path is not None else None
        if jar_path is not None:
            try:
                jar_bytes = jar_path.read_bytes()
                if len(jar_bytes) > run.policy.max_artifact_bytes:
                    raise MavenAcquisitionError("LIMIT_EXCEEDED", "local Maven artifact exceeds max_artifact_bytes")
                run.consume("snapshot_bytes", len(jar_bytes))
                lineage, source = _lineage(
                    source_kind="local_maven_repository",
                    source_locator=str(jar_path),
                    data=jar_bytes,
                    observed_at=observed_at,
                    supplied=supplied_provenance,
                )
                sources.append(source)
                artifacts.append(self._artifact_record(component, artifact_url, jar_bytes, pom_values, lineage, "jar", run, jar_path))
            except (OSError, MavenAcquisitionError) as exc:
                errors.append({"code": getattr(exc, "code", "SOURCE_UNAVAILABLE"), "message": str(exc), "source": str(jar_path)})
        if not records:
            lineage_source = sources[0] if sources else None
            if lineage_source is not None:
                lineage = self._source_provenance(lineage_source, observed_at)
                records.append(_record(component, f"file://{repository_root}", selected, artifact_url, True, package_available, lineage))
        else:
            records[0]["version_metadata"]["artifact_url"] = artifact_url
            records[0]["candidate_availability"]["package_available"] = package_available
        if declared and pom_values.get("version") and pom_values["version"] != declared:
            warnings.append({"code": "IDENTITY_CONFLICT", "message": "declared Maven version differs from local POM version", "declared": declared, "resolved": pom_values["version"]})
        return records, artifacts, versions, sources, warnings, errors

    def _remote_source(
        self,
        component: Mapping[str, Any],
        repository: str,
        observed_at: str,
        supplied_provenance: Mapping[str, Any] | None,
        run: _Run,
        declared: str | None,
    ) -> tuple[list[Mapping[str, Any]], list[Mapping[str, Any]], list[str], list[Mapping[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
        parsed = urlsplit(repository)
        host = (parsed.hostname or "").casefold()
        if parsed.scheme not in {"http", "https"} or not host or host not in run.policy.allowed_repository_hosts:
            return [], [], [], [], [], [{"code": "ALLOWLIST_REJECTED", "message": "repository host or scheme is not allowlisted", "source": repository}]
        if not run.policy.allow_network:
            return [], [], [], [], [], [{"code": "NETWORK_DISABLED", "message": "network acquisition is disabled by policy", "source": repository}]
        group_path = "/".join(quote(part, safe="") for part in str(component["group_id"]).split("."))
        artifact = quote(str(component["artifact_id"]), safe="")
        base = repository.rstrip("/") + "/"
        metadata_url = urljoin(base, f"{group_path}/{artifact}/{MAVEN_METADATA_NAME}")
        records: list[Mapping[str, Any]] = []
        artifacts: list[Mapping[str, Any]] = []
        sources: list[Mapping[str, Any]] = []
        warnings: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        try:
            metadata_bytes = self._http_get(metadata_url, run, max_bytes=run.policy.max_metadata_bytes, download=False)
            versions, release, latest = _metadata(metadata_bytes, run.policy)
            sources.append(_lineage(source_kind="maven_repository", source_locator=metadata_url, data=metadata_bytes, observed_at=observed_at, supplied=supplied_provenance)[1])
            selected = declared if declared in versions else (release or latest or (versions[-1] if versions else None))
            if selected is None:
                warnings.append({"code": "UNKNOWN_VALUE", "message": "Maven metadata contains no usable version", "source": metadata_url})
                return [], [], list(versions), sources, warnings, errors
            metadata_lineage = _lineage(source_kind="maven_repository", source_locator=metadata_url, data=metadata_bytes, observed_at=observed_at, supplied=supplied_provenance)[0]
            records.append(_record(component, repository, selected, None, True, None, metadata_lineage))
        except MavenAcquisitionError as exc:
            errors.append({"code": exc.code, "message": str(exc), "source": exc.source or metadata_url})
            return [], [], [], sources, warnings, errors
        pom_url = urljoin(base, f"{group_path}/{artifact}/{quote(selected, safe='')}/{artifact}-{quote(selected, safe='')}.pom")
        pom_values: dict[str, str] = {}
        try:
            pom_bytes = self._http_get(pom_url, run, max_bytes=run.policy.max_pom_bytes, download=False)
            pom_values = _pom(pom_bytes, run.policy)
            lineage, source = _lineage(source_kind="maven_repository", source_locator=pom_url, data=pom_bytes, observed_at=observed_at, supplied=supplied_provenance)
            sources.append(source)
            artifacts.append(self._artifact_record(component, pom_url, pom_bytes, pom_values, lineage, "pom", run, None))
        except MavenAcquisitionError as exc:
            errors.append({"code": exc.code, "message": str(exc), "source": exc.source or pom_url})
        jar_url = urljoin(base, f"{group_path}/{artifact}/{quote(selected, safe='')}/{artifact}-{quote(selected, safe='')}.jar")
        package_available = False
        try:
            self._http_get(jar_url, run, max_bytes=0, method="HEAD", download=False)
            package_available = True
            if run.policy.allow_download:
                jar_bytes = self._http_get(jar_url, run, max_bytes=run.policy.max_artifact_bytes, download=True)
                lineage, source = _lineage(source_kind="maven_repository", source_locator=jar_url, data=jar_bytes, observed_at=observed_at, supplied=supplied_provenance)
                sources.append(source)
                artifacts.append(self._artifact_record(component, jar_url, jar_bytes, pom_values, lineage, "jar", run, None))
        except MavenAcquisitionError as exc:
            if exc.code not in {"HTTP_404", "SOURCE_UNAVAILABLE"}:
                errors.append({"code": exc.code, "message": str(exc), "source": exc.source or jar_url})
        records[0]["version_metadata"]["artifact_url"] = jar_url
        records[0]["candidate_availability"]["package_available"] = package_available
        if not package_available:
            warnings.append({"code": "UNKNOWN_VALUE", "message": "Maven artifact availability could not be verified", "source": jar_url})
        if declared and pom_values.get("version") and pom_values["version"] != declared:
            warnings.append({"code": "IDENTITY_CONFLICT", "message": "declared Maven version differs from POM version", "declared": declared, "resolved": pom_values["version"]})
        return records, artifacts, list(versions), sources, warnings, errors

    def _http_get(self, url: str, run: _Run, *, max_bytes: int, method: str = "GET", download: bool) -> bytes:
        run.consume("network_requests")
        request = Request(url, method=method, headers={"Accept": "application/xml, application/java-archive, text/plain"})
        try:
            with build_opener(_NoRedirect()).open(request, timeout=run.policy.timeout_seconds) as response:
                if getattr(response, "status", 200) == 404:
                    raise MavenAcquisitionError("HTTP_404", "Maven resource was not found", source=url)
                if method == "HEAD":
                    return b""
                data = response.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise MavenAcquisitionError("LIMIT_EXCEEDED", "remote Maven resource exceeds configured limit", source=url)
                run.consume("snapshot_bytes", len(data))
                if download:
                    run.consume("download_bytes", len(data), download=True)
                return data
        except MavenAcquisitionError:
            raise
        except HTTPError as exc:
            code = "HTTP_404" if exc.code == 404 else "SOURCE_UNAVAILABLE"
            raise MavenAcquisitionError(code, f"Maven HTTP request failed: {exc.code}", source=url) from exc
        except (OSError, URLError, TimeoutError) as exc:
            raise MavenAcquisitionError("SOURCE_UNAVAILABLE", f"Maven HTTP request failed: {exc}", source=url) from exc

    def _artifact_record(
        self,
        component: Mapping[str, Any],
        url: str,
        data: bytes,
        pom_values: Mapping[str, str],
        provenance: Mapping[str, Any],
        kind: str,
        run: _Run,
        path: Path | None,
    ) -> dict[str, Any]:
        digest = _sha256(data)
        record: dict[str, Any] = {
            "component_ref": component["component_ref"],
            "url": url,
            "artifact_url": url,
            "artifact_bytes": data if kind == "jar" else None,
            "pom": data if kind == "pom" else None,
            "metadata": {
                "groupId": pom_values.get("groupId", component["group_id"]),
                "artifactId": pom_values.get("artifactId", component["artifact_id"]),
                "version": pom_values.get("version", component.get("version", "")),
                "ecosystem": "maven",
                "location": str(path) if path is not None else url,
            },
            "digest": f"sha256:{digest}",
            "integrity": {"status": "LOCAL_HASH_ONLY", "algorithm": "sha256", "computed": digest},
            "authenticity": {"status": "NOT_CHECKED", "publisher_signature": "UNKNOWN"},
            "provenance": dict(provenance),
            "evidence_reference_ids": list(provenance["evidence_reference_ids"]),
            "observed_at": provenance["observed_at"],
            "input_transport": "local",
            "executed": False,
            "network_accessed": path is None,
        }
        if kind == "pom":
            record.pop("artifact_bytes")
        else:
            record.pop("pom")
        return record

    @staticmethod
    def _source_provenance(source: Mapping[str, Any], observed_at: str) -> dict[str, Any]:
        return {
            "source_identity_id": source["source_identity_id"],
            "acquisition_event_id": source["acquisition_event_id"],
            "snapshot_identity_id": source["snapshot_identity_id"],
            "content_identity_id": source["content_identity_id"],
            "locator": {"kind": "file_path" if source["kind"] == "local_maven_repository" else "uri", "value": source["locator"]},
            "observed_at": observed_at,
            "evidence_reference_ids": [_uuid({"content": source["content_identity_id"], "locator": source["locator"]})],
        }


def acquire_maven(component: Mapping[str, Any] | str, **kwargs: Any) -> MavenAcquisitionResult:
    """Functional convenience entry point for the standalone acquisition seam."""

    return MavenAcquisition().acquire(component, **kwargs)


MavenAcquirer = MavenAcquisition


__all__ = [
    "DEFAULT_REPOSITORY",
    "MAVEN_METADATA_NAME",
    "MavenAcquisition",
    "MavenAcquisitionError",
    "MavenAcquisitionPolicy",
    "MavenAcquisitionResult",
    "MavenAcquirer",
    "acquire_maven",
]
