"""Bounded, read-only artifact acquisition and metadata inspection.

This module deliberately stops at bytes and metadata.  It does not execute
JARs, POMs, ZIP members, scripts, or package-manager commands.  The returned
records are shaped for the existing ``artifact-inspection`` provider.
"""

from __future__ import annotations

import hashlib
import io
import os
import posixpath
import fnmatch
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from xml.etree import ElementTree


class ArtifactAcquisitionError(ValueError):
    """A candidate cannot be safely acquired or inspected."""

    def __init__(self, code: str, message: str, *, status: str = "FAILED", details: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.details = dict(details or {})


@dataclass(frozen=True, slots=True)
class ArtifactAcquisitionLimits:
    """Conservative ceilings for one acquisition call."""

    max_candidates: int = 32
    max_candidate_expansions: int = 128
    max_snapshot_bytes: int = 16 * 1024 * 1024
    max_download_bytes: int = 16 * 1024 * 1024
    max_network_requests: int = 4
    max_zip_entries: int = 512
    max_manifest_bytes: int = 512 * 1024
    max_pom_bytes: int = 2 * 1024 * 1024
    timeout_seconds: float = 5.0

    def __post_init__(self) -> None:
        for name in (
            "max_candidates",
            "max_candidate_expansions",
            "max_snapshot_bytes",
            "max_download_bytes",
            "max_network_requests",
            "max_zip_entries",
            "max_manifest_bytes",
            "max_pom_bytes",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if not isinstance(self.timeout_seconds, (int, float)) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")

    @classmethod
    def from_value(cls, value: Any | None) -> "ArtifactAcquisitionLimits":
        if value is None:
            return cls()
        if isinstance(value, cls):
            return value
        if isinstance(value, Mapping):
            values = {name: value[name] for name in cls.__dataclass_fields__ if name in value}
        else:
            values = {}
            for name in cls.__dataclass_fields__:
                if hasattr(value, name):
                    values[name] = getattr(value, name)
            # ResourceLimits names are intentionally mapped without changing it.
            if hasattr(value, "max_provider_timeout_seconds") and "timeout_seconds" not in values:
                values["timeout_seconds"] = getattr(value, "max_provider_timeout_seconds")
        return cls(**values)


@dataclass(frozen=True, slots=True)
class ArtifactAcquisitionResult:
    status: str
    records: tuple[Mapping[str, Any], ...] = ()
    gaps: tuple[Mapping[str, Any], ...] = ()
    errors: tuple[Mapping[str, Any], ...] = ()
    warnings: tuple[Mapping[str, Any], ...] = ()
    resource_usage: Mapping[str, int] = field(default_factory=dict)

    @property
    def artifact_inspection_records(self) -> tuple[Mapping[str, Any], ...]:
        return self.records

    def to_mapping(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "records": [dict(item) for item in self.records],
            "artifact_inspection_records": [dict(item) for item in self.records],
            "gaps": [dict(item) for item in self.gaps],
            "errors": [dict(item) for item in self.errors],
            "warnings": [dict(item) for item in self.warnings],
            "resource_usage": dict(self.resource_usage),
        }


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request: Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise ArtifactAcquisitionError("REDIRECT_BLOCKED", "HTTP redirects are not permitted", status="BLOCKED")


def _text(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ArtifactAcquisitionError("SCHEMA_FAILED", f"{field_name} must be a non-empty string")
    return value.strip()


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _archive_name(name: str) -> str:
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or any(part == ".." for part in normalized.split("/")):
        raise ArtifactAcquisitionError("TRAVERSAL_REJECTED", f"archive member path is unsafe: {name}", status="BLOCKED")
    return normalized


def _path_parts(value: str) -> tuple[str, ...]:
    normalized = value.replace("\\", "/")
    if normalized.startswith("/"):
        parts = tuple(part for part in normalized.split("/") if part)
    else:
        parts = tuple(part for part in normalized.split("/") if part)
    if any(part == ".." for part in parts):
        raise ArtifactAcquisitionError("TRAVERSAL_REJECTED", f"path traversal is not permitted: {value}", status="BLOCKED")
    return parts


def _under_root(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _read_bounded(stream: Any, limit: int, *, code: str = "ARTIFACT_TOO_LARGE") -> bytes:
    if limit < 1:
        raise ArtifactAcquisitionError("LIMIT_EXCEEDED", "byte limit is zero", status="BLOCKED")
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(min(1024 * 1024, limit - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ArtifactAcquisitionError(code, "artifact exceeds configured byte limit", status="BLOCKED", details={"limit": limit})
        chunks.append(chunk)
    return b"".join(chunks)


def _manifest(raw: bytes, limit: int) -> dict[str, str]:
    if len(raw) > limit:
        raise ArtifactAcquisitionError("MANIFEST_TOO_LARGE", "JAR manifest exceeds configured limit", status="BLOCKED")
    try:
        text = raw.decode("iso-8859-1")
    except UnicodeDecodeError as exc:
        raise ArtifactAcquisitionError("MANIFEST_INVALID", "JAR manifest is not decodable") from exc
    result: dict[str, str] = {}
    current: str | None = None
    for line in text.splitlines():
        if line.startswith(" "):
            if current is None:
                raise ArtifactAcquisitionError("MANIFEST_INVALID", "manifest continuation has no field")
            result[current] += line[1:]
            continue
        if not line:
            current = None
            continue
        if ":" not in line:
            raise ArtifactAcquisitionError("MANIFEST_INVALID", "manifest field is malformed")
        key, value = line.split(":", 1)
        current = _text(key, "manifest key")
        result[current] = value.lstrip()
    return result


def _xml_pom(raw: bytes, limit: int) -> dict[str, Any]:
    if len(raw) > limit:
        raise ArtifactAcquisitionError("POM_TOO_LARGE", "POM exceeds configured limit", status="BLOCKED")
    lowered = raw.decode("utf-8", errors="ignore").casefold()
    if any(token in lowered for token in ("<!doctype", "<!entity", "system \"", "public \"")):
        raise ArtifactAcquisitionError("POM_UNSAFE_XML", "POM DTD/entity content is not accepted", status="BLOCKED")
    try:
        root = ElementTree.fromstring(raw)
    except ElementTree.ParseError as exc:
        raise ArtifactAcquisitionError("POM_INVALID", f"POM XML could not be parsed: {exc}") from exc
    result: dict[str, Any] = {}
    for child in list(root):
        name = child.tag.rsplit("}", 1)[-1]
        if name in {"groupId", "artifactId", "version", "packaging", "url"} and child.text:
            result[name] = child.text.strip()
        if name == "properties":
            properties = {}
            for prop in list(child):
                prop_name = prop.tag.rsplit("}", 1)[-1]
                if prop.text and prop.text.strip():
                    properties[prop_name] = prop.text.strip()
            if properties:
                result["properties"] = properties
    return result


def _java_compatibility(manifest: Mapping[str, Any], pom: Mapping[str, Any]) -> dict[str, Any]:
    keys = ("Build-Jdk-Spec", "Build-Jdk", "Created-By", "Java-Version", "Bundle-RequiredExecutionEnvironment")
    result = {key: manifest[key] for key in keys if key in manifest}
    properties = _mapping(pom.get("properties"))
    for key in ("maven.compiler.release", "maven.compiler.source", "maven.compiler.target", "java.version"):
        if key in properties:
            result[key] = properties[key]
    return result


def _coordinate(record: Mapping[str, Any], pom: Mapping[str, Any], manifest: Mapping[str, Any]) -> dict[str, str]:
    component = _mapping(record.get("component"))
    namespace = component.get("namespace", component.get("groupId", record.get("groupId", pom.get("groupId", manifest.get("Implementation-Vendor-Id")))) )
    name = component.get("name", component.get("artifactId", record.get("artifactId", pom.get("artifactId", manifest.get("Implementation-Title")))) )
    version = component.get("version", record.get("version", pom.get("version", manifest.get("Implementation-Version"))))
    result = {}
    for key, value in (("namespace", namespace), ("name", name), ("version", version)):
        if value is not None:
            result[key] = _text(value, f"component.{key}")
    ecosystem = component.get("ecosystem", record.get("ecosystem"))
    if ecosystem is None and (pom or namespace and name):
        ecosystem = "maven"
    if ecosystem is not None:
        result["ecosystem"] = _text(ecosystem, "component.ecosystem")
    return result


def _expected_sha256(record: Mapping[str, Any]) -> str | None:
    value = record.get("expected_sha256", record.get("sha256"))
    if value is None and isinstance(record.get("digest"), Mapping):
        digest = record["digest"]
        if str(digest.get("algorithm", "")).casefold() == "sha256":
            value = digest.get("value")
    if value is None and isinstance(record.get("digest"), str):
        value = record["digest"]
    if value is None:
        return None
    value = _text(value, "expected SHA-256")
    if value.casefold().startswith("sha256:"):
        value = value.split(":", 1)[1]
    if len(value) != 64 or any(char not in "0123456789abcdefABCDEF" for char in value):
        raise ArtifactAcquisitionError("INVALID_DIGEST", "expected SHA-256 is malformed")
    return value.casefold()


def _result_error(exc: ArtifactAcquisitionError, candidate: Any) -> dict[str, Any]:
    error = {"code": exc.code, "message": str(exc), "status": exc.status, "candidate": str(candidate)}
    if exc.details:
        error["details"] = dict(exc.details)
    return error


class ArtifactAcquirer:
    """Acquire artifacts from explicitly allowlisted local roots or HTTP hosts."""

    def __init__(
        self,
        *,
        local_roots: Sequence[str | os.PathLike[str]] = (),
        allowed_http_hosts: Sequence[str] = (),
        limits: Any | None = None,
    ) -> None:
        self.limits = ArtifactAcquisitionLimits.from_value(limits)
        self.local_roots = tuple(Path(root).expanduser().resolve() for root in local_roots)
        self.allowed_http_hosts = frozenset(str(host).casefold().rstrip(".") for host in allowed_http_hosts)
        self.usage = {key: 0 for key in ("candidates", "candidate_expansions", "network_requests", "download_bytes", "snapshot_bytes", "zip_entries")}

    def _reserve(self, name: str, amount: int, limit_name: str) -> None:
        limit = getattr(self.limits, limit_name)
        if amount < 0 or self.usage[name] + amount > limit:
            raise ArtifactAcquisitionError("LIMIT_EXCEEDED", f"{name} exceeds configured limit", status="BLOCKED", details={"used": self.usage[name], "requested": amount, "limit": limit})
        self.usage[name] += amount

    def _local_path(self, value: str) -> Path:
        _path_parts(value)
        requested = Path(value).expanduser()
        roots = self.local_roots
        if requested.is_absolute():
            candidates = (requested,)
        else:
            candidates = tuple(root / requested for root in roots)
        for candidate in candidates:
            resolved = candidate.resolve(strict=False)
            for root in roots:
                if _under_root(resolved, root):
                    if not resolved.exists():
                        continue
                    return resolved
        raise ArtifactAcquisitionError("SOURCE_NOT_ALLOWLISTED", "local artifact path is missing or outside allowlisted roots", status="BLOCKED", details={"path": value})

    def _read_local(self, path: Path) -> bytes:
        if path.is_dir() or not path.is_file():
            raise ArtifactAcquisitionError("SOURCE_UNAVAILABLE", "local artifact is not a regular file")
        size = path.stat().st_size
        if size > self.limits.max_snapshot_bytes:
            raise ArtifactAcquisitionError("ARTIFACT_TOO_LARGE", "local artifact exceeds max_snapshot_bytes", status="BLOCKED", details={"size": size, "limit": self.limits.max_snapshot_bytes})
        with path.open("rb") as stream:
            raw = _read_bounded(stream, self.limits.max_snapshot_bytes)
        self._reserve("snapshot_bytes", len(raw), "max_snapshot_bytes")
        return raw

    def _validate_url(self, value: str) -> str:
        parsed = urlsplit(_text(value, "artifact URL"))
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise ArtifactAcquisitionError("SOURCE_NOT_ALLOWLISTED", "artifact URL must be an authenticated-free HTTP(S) URL", status="BLOCKED")
        if parsed.hostname.casefold().rstrip(".") not in self.allowed_http_hosts and parsed.netloc.casefold() not in self.allowed_http_hosts:
            raise ArtifactAcquisitionError("SOURCE_NOT_ALLOWLISTED", "HTTP host is not allowlisted", status="BLOCKED", details={"host": parsed.hostname})
        _path_parts(unquote(parsed.path))
        return parsed.geturl()

    def _read_http(self, url: str) -> bytes:
        url = self._validate_url(url)
        self._reserve("network_requests", 1, "max_network_requests")
        request = Request(url, headers={"Accept": "application/java-archive, application/xml, application/zip, */*"}, method="GET")
        try:
            with build_opener(_NoRedirect()).open(request, timeout=self.limits.timeout_seconds) as response:
                content_length = response.headers.get("Content-Length")
                if content_length and content_length.isdigit() and int(content_length) > self.limits.max_download_bytes:
                    raise ArtifactAcquisitionError("DOWNLOAD_TOO_LARGE", "HTTP artifact exceeds max_download_bytes", status="BLOCKED")
                raw = _read_bounded(response, self.limits.max_download_bytes, code="DOWNLOAD_TOO_LARGE")
        except ArtifactAcquisitionError:
            raise
        except HTTPError as exc:
            raise ArtifactAcquisitionError("SOURCE_UNAVAILABLE", f"HTTP source returned {exc.code}") from exc
        except (URLError, OSError, TimeoutError) as exc:
            raise ArtifactAcquisitionError("SOURCE_UNAVAILABLE", f"HTTP source could not be read: {exc}") from exc
        self._reserve("download_bytes", len(raw), "max_download_bytes")
        self._reserve("snapshot_bytes", len(raw), "max_snapshot_bytes")
        return raw

    def _discover(self, patterns: Sequence[str]) -> list[dict[str, Any]]:
        discovered: list[dict[str, Any]] = []
        for pattern in patterns:
            pattern = _text(pattern, "discovery pattern")
            _path_parts(pattern)
            if Path(pattern).is_absolute():
                raise ArtifactAcquisitionError("TRAVERSAL_REJECTED", "discovery pattern must be relative", status="BLOCKED")
            for root in self.local_roots:
                stack = [root]
                while stack:
                    directory = stack.pop()
                    try:
                        entries = sorted(os.scandir(directory), key=lambda item: item.name)
                    except OSError as exc:
                        raise ArtifactAcquisitionError("SOURCE_UNAVAILABLE", f"local discovery failed: {exc}") from exc
                    for entry in entries:
                        self._reserve("candidate_expansions", 1, "max_candidate_expansions")
                        path = Path(entry.path).resolve(strict=False)
                        if not _under_root(path, root):
                            continue
                        relative = path.relative_to(root).as_posix()
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(path)
                        elif entry.is_file(follow_symlinks=False) and fnmatch.fnmatch(relative, pattern):
                            discovered.append({"local_path": relative})
                            if len(discovered) >= self.limits.max_candidates:
                                return discovered
        return discovered

    def _inspect(self, raw: bytes, candidate: Mapping[str, Any], source_name: str) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        suffix = Path(source_name).suffix.casefold()
        manifest: dict[str, str] = {}
        pom: dict[str, Any] = {}
        archive_entries: list[dict[str, Any]] = []
        if suffix in {".jar", ".zip", ".war", ".ear"} or raw.startswith(b"PK"):
            try:
                with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                    infos = archive.infolist()
                    if len(infos) > self.limits.max_zip_entries:
                        raise ArtifactAcquisitionError("ZIP_ENTRY_LIMIT", "archive has too many entries", status="BLOCKED")
                    total_size = 0
                    for info in infos:
                        name = _archive_name(info.filename)
                        total_size += info.file_size
                        if total_size > self.limits.max_snapshot_bytes:
                            raise ArtifactAcquisitionError("ZIP_UNPACKED_LIMIT", "archive expands beyond snapshot limit", status="BLOCKED")
                        archive_entries.append({"name": name, "compressed_size": info.compress_size, "size": info.file_size})
                    for info in infos:
                        name = _archive_name(info.filename)
                        lowered = name.casefold()
                        if lowered == "meta-inf/manifest.mf":
                            manifest = _manifest(archive.read(info), self.limits.max_manifest_bytes)
                        elif lowered == "pom.xml" or (lowered.startswith("meta-inf/maven/") and lowered.endswith("/pom.xml")):
                            pom = _xml_pom(archive.read(info), self.limits.max_pom_bytes)
            except ArtifactAcquisitionError:
                raise
            except (zipfile.BadZipFile, OSError, ValueError) as exc:
                raise ArtifactAcquisitionError("ZIP_INVALID", f"artifact ZIP/JAR could not be inspected: {exc}") from exc
        elif suffix in {".pom", ".xml"} or raw.lstrip().startswith(b"<"):
            pom = _xml_pom(raw, self.limits.max_pom_bytes)
        media_type = {".jar": "application/java-archive", ".war": "application/java-archive", ".ear": "application/java-archive", ".zip": "application/zip", ".pom": "application/xml", ".xml": "application/xml"}.get(suffix)
        if media_type is None:
            media_type = "application/java-archive" if archive_entries else "application/octet-stream"
        return manifest, pom, {"media_type": media_type, "archive_entries": archive_entries, "java_compatibility": _java_compatibility(manifest, pom)}

    def _record(self, candidate: Mapping[str, Any], raw: bytes, *, source_name: str, source_kind: str, source_url: str | None = None, local_path: Path | None = None) -> dict[str, Any]:
        digest = hashlib.sha256(raw).hexdigest()
        expected = _expected_sha256(candidate)
        if expected is not None and expected != digest:
            raise ArtifactAcquisitionError("CONTENT_MISMATCH", "local SHA-256 does not match expected digest", details={"expected": expected, "actual": digest})
        manifest, pom, metadata = self._inspect(raw, candidate, source_name)
        component = dict(_mapping(candidate.get("component")))
        component.update({key: value for key, value in _coordinate(candidate, pom, manifest).items() if key not in component})
        if local_path is not None:
            component.setdefault("location", str(local_path))
        elif source_url is not None:
            component.setdefault("location", source_url)
        signature = candidate.get("signature", candidate.get("publisher_signature"))
        if signature is not None:
            signature = _text(signature, "publisher signature")
        record: dict[str, Any] = {
            "artifact_bytes": raw,
            "local_sha256": digest,
            # Keep the locally observed content identity available to the
            # runtime materializer.  This is a content hash, not publisher
            # authenticity evidence.
            "content_sha256": digest,
            "size_bytes": len(raw),
            "digest": {"algorithm": "sha256", "value": digest},
            "media_type": metadata["media_type"],
            "component": component,
            "artifact_kind": "archive" if metadata["archive_entries"] else ("pom" if pom else "opaque"),
            "archive_entries": metadata["archive_entries"],
            "java_compatibility": metadata["java_compatibility"],
            "integrity": {"local_sha256": digest, "expected_sha256": expected, "status": "VERIFIED" if expected in {None, digest} else "MISMATCH"},
            "publisher_authenticity": {"status": "UNKNOWN", "signature_present": signature is not None, "verification": "NOT_PERFORMED"},
            "acquisition_source": source_kind,
        }
        if manifest:
            record["manifest"] = manifest
        if pom:
            record["pom_metadata"] = pom
        if signature is not None:
            record["signature"] = signature
        if source_url is not None:
            record.update({"artifact_url": source_url, "url": source_url})
        if local_path is not None:
            record.update({"local_path": str(local_path), "artifact_path": str(local_path)})
        # Provenance is copied only when supplied; acquisition must not invent IDs.
        provenance = candidate.get("provenance")
        if isinstance(provenance, Mapping):
            record["provenance"] = dict(provenance)
        evidence_refs = candidate.get("evidence_reference_ids")
        if evidence_refs is None and isinstance(provenance, Mapping):
            evidence_refs = provenance.get("evidence_reference_ids", provenance.get("evidence_references"))
        if evidence_refs is not None:
            record["evidence_reference_ids"] = list(evidence_refs) if isinstance(evidence_refs, (list, tuple)) else evidence_refs
        for key in ("source_locators", "observed_at"):
            if key in candidate:
                record[key] = candidate[key]
        return record

    def acquire(self, candidates: Iterable[Mapping[str, Any] | str] = (), *, discovery_patterns: Sequence[str] = ()) -> ArtifactAcquisitionResult:
        records: list[Mapping[str, Any]] = []
        gaps: list[Mapping[str, Any]] = []
        errors: list[Mapping[str, Any]] = []
        try:
            candidate_list: list[Any] = list(candidates)
            if discovery_patterns:
                candidate_list.extend(self._discover(discovery_patterns))
            if len(candidate_list) > self.limits.max_candidates:
                raise ArtifactAcquisitionError("CANDIDATE_LIMIT", "artifact candidates exceed max_candidates", status="BLOCKED")
        except ArtifactAcquisitionError as exc:
            return ArtifactAcquisitionResult(exc.status, tuple(records), tuple(gaps), (_result_error(exc, "discovery"),), resource_usage=dict(self.usage))
        for candidate in candidate_list:
            try:
                self._reserve("candidates", 1, "max_candidates")
                if isinstance(candidate, str):
                    candidate = {"local_path": candidate}
                if not isinstance(candidate, Mapping):
                    raise ArtifactAcquisitionError("SCHEMA_FAILED", "artifact candidate must be a mapping or path")
                candidate = dict(candidate)
                local_value = candidate.get("local_path", candidate.get("path", candidate.get("artifact_path")))
                url_value = candidate.get("artifact_url", candidate.get("url", candidate.get("download_url")))
                if local_value is not None:
                    path = self._local_path(_text(local_value, "local artifact path"))
                    raw = self._read_local(path)
                    record = self._record(candidate, raw, source_name=path.name, source_kind="local", local_path=path)
                elif url_value is not None:
                    url = self._validate_url(_text(url_value, "artifact URL"))
                    raw = self._read_http(url)
                    record = self._record(candidate, raw, source_name=Path(urlsplit(url).path).name or "artifact", source_kind="http", source_url=url)
                else:
                    coordinates = _mapping(candidate.get("coordinates"))
                    if coordinates:
                        group = _text(coordinates.get("groupId", coordinates.get("namespace")), "coordinates.groupId")
                        name = _text(coordinates.get("artifactId", coordinates.get("name")), "coordinates.artifactId")
                        version = _text(coordinates.get("version"), "coordinates.version")
                        candidate = {**candidate, "local_path": str(Path(group.replace(".", "/")) / name / version / f"{name}-{version}.jar")}
                        path = self._local_path(candidate["local_path"])
                        raw = self._read_local(path)
                        record = self._record(candidate, raw, source_name=path.name, source_kind="local", local_path=path)
                    else:
                        gaps.append({"code": "MISSING_SOURCE", "status": "UNKNOWN", "message": "artifact has no allowlisted local path or HTTP URL"})
                        continue
                if "provenance" not in record:
                    gaps.append({"code": "MISSING_PROVENANCE", "status": "UNKNOWN", "message": "artifact record has no caller-supplied provenance"})
                gaps.append({"code": "PUBLISHER_AUTHENTICITY_UNKNOWN", "status": "UNKNOWN", "message": "publisher authenticity/signature was not independently verified"})
                records.append(record)
            except ArtifactAcquisitionError as exc:
                errors.append(_result_error(exc, candidate))
        if records:
            status = "PARTIAL" if errors else "COLLECTED"
        elif errors:
            status = "BLOCKED" if all(item.get("status") == "BLOCKED" for item in errors) else "FAILED"
        else:
            status = "UNKNOWN"
        return ArtifactAcquisitionResult(status, tuple(records), tuple(gaps), tuple(errors), resource_usage=dict(self.usage))


def acquire_artifacts(candidates: Iterable[Mapping[str, Any] | str] = (), *, local_roots: Sequence[str | os.PathLike[str]] = (), allowed_http_hosts: Sequence[str] = (), limits: Any | None = None, discovery_patterns: Sequence[str] = ()) -> ArtifactAcquisitionResult:
    """Acquire and inspect bounded artifact candidates."""
    return ArtifactAcquirer(local_roots=local_roots, allowed_http_hosts=allowed_http_hosts, limits=limits).acquire(candidates, discovery_patterns=discovery_patterns)


def acquire_artifact(candidate: Mapping[str, Any] | str, **kwargs: Any) -> ArtifactAcquisitionResult:
    return acquire_artifacts((candidate,), **kwargs)


ArtifactAcquisition = ArtifactAcquirer

__all__ = [
    "ArtifactAcquisition",
    "ArtifactAcquisitionError",
    "ArtifactAcquisitionLimits",
    "ArtifactAcquisitionResult",
    "ArtifactAcquirer",
    "acquire_artifact",
    "acquire_artifacts",
]
