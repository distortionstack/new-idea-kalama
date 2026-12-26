"""Bounded, read-only discovery of local build, package, and runtime context.

The collector only reads files below caller-selected allowlisted roots.  It
does not execute package managers, build tools, containers, or downloaded
content.  The returned groups are shaped for the existing dependency-graph,
build-context, runtime-observation, and package-context providers.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import UUID
from xml.etree import ElementTree

from standalone_evidence_collector.providers.models import ResourceLimits
from standalone_evidence_collector.serialization import canonical_bytes
from standalone_evidence_collector.validation.identifiers import validate_uuid_v4


_DEFAULT_TIME = "1970-01-01T00:00:00Z"
_KNOWN_BUILD_FILES = frozenset({"pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"})
_KNOWN_PACKAGE_FILES = frozenset(
    {
        "var/lib/dpkg/status",
        "lib/apk/db/installed",
        "var/lib/apk/db/installed",
        "var/lib/rpm/packages.json",
        "var/lib/rpm/rpmdb.json",
        "var/lib/rpm/packages",
        "var/lib/rpm/rpmdb.sqlite",
        "var/lib/rpm/rpmdb.sqlite3",
        "etc/apt/sources.list",
        "etc/apk/repositories",
        "etc/os-release",
    }
)
_KNOWN_RUNTIME_FILES = frozenset({"etc/os-release", "proc/version", "proc/1/cmdline", "runtime.version"})
_UUID_FIELDS = ("source_identity_id", "acquisition_event_id", "snapshot_identity_id", "content_identity_id")


class LocalContextAcquisitionError(ValueError):
    """The local acquisition request is malformed or violates its policy."""


@dataclass(frozen=True, slots=True)
class LocalContextPolicy:
    """Explicit roots and conservative ceilings for one local discovery call."""

    allowed_roots: tuple[str, ...] = ()
    max_file_bytes: int = 4 * 1024 * 1024
    max_total_bytes: int = 16 * 1024 * 1024
    max_files: int = 256
    max_scan_entries: int = 4096
    max_records: int = 512

    def __post_init__(self) -> None:
        roots = tuple(sorted({str(Path(item).expanduser().resolve(strict=False)) for item in self.allowed_roots}))
        object.__setattr__(self, "allowed_roots", roots)
        for name in ("max_file_bytes", "max_total_bytes", "max_files", "max_scan_entries", "max_records"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | None) -> "LocalContextPolicy":
        if value is None:
            return cls()
        if not isinstance(value, Mapping):
            raise TypeError("local context policy must be a mapping")
        roots = value.get("allowed_roots", value.get("allowlisted_roots", value.get("allowed_local_roots", ())))
        if isinstance(roots, (str, bytes)):
            roots = (str(roots),)
        if roots is None or not isinstance(roots, Sequence):
            raise TypeError("allowed_roots must be a bounded sequence")
        names = ("max_file_bytes", "max_total_bytes", "max_files", "max_scan_entries", "max_records")
        return cls(allowed_roots=tuple(str(item) for item in roots), **{name: value[name] for name in names if name in value})

    @classmethod
    def from_resource_limits(cls, value: ResourceLimits | Mapping[str, Any] | None, *, allowed_roots: Sequence[str] = ()) -> "LocalContextPolicy":
        if value is None:
            return cls(allowed_roots=tuple(allowed_roots))
        values: dict[str, Any] = {"allowed_roots": tuple(allowed_roots)}
        source = value if isinstance(value, Mapping) else {name: getattr(value, name) for name in dir(value) if name.startswith("max_")}
        for target, aliases in {
            "max_file_bytes": ("max_snapshot_bytes", "max_file_bytes"),
            "max_total_bytes": ("max_snapshot_bytes", "max_total_bytes"),
            "max_files": ("max_candidates", "max_files"),
            "max_records": ("max_candidates", "max_records"),
        }.items():
            for alias in aliases:
                if alias in source:
                    values[target] = source[alias]
                    break
        return cls(**values)


@dataclass(frozen=True, slots=True)
class LocalContextResult:
    status: str
    provider_inputs: Mapping[str, Any] = field(default_factory=dict)
    sources: tuple[Mapping[str, Any], ...] = ()
    gaps: tuple[Mapping[str, Any], ...] = ()
    errors: tuple[Mapping[str, Any], ...] = ()
    warnings: tuple[Mapping[str, Any], ...] = ()
    resource_usage: Mapping[str, int] = field(default_factory=dict)

    def to_mapping(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "provider_inputs": _plain(self.provider_inputs),
            "sources": _plain(self.sources),
            "gaps": _plain(self.gaps),
            "errors": _plain(self.errors),
            "warnings": _plain(self.warnings),
            "resource_usage": dict(self.resource_usage),
            "collection_metadata": {
                "read_only": True,
                "execution_performed": False,
                "network_accessed": False,
            },
        }

    @property
    def dependency_records(self) -> Mapping[str, Any]:
        return self.provider_inputs.get("dependency_graph", {})

    @property
    def build_context(self) -> Mapping[str, Any]:
        return self.provider_inputs.get("build_context", {})

    @property
    def runtime_observation(self) -> Mapping[str, Any]:
        return self.provider_inputs.get("runtime_observation", {})

    @property
    def package_context(self) -> Sequence[Mapping[str, Any]]:
        return self.provider_inputs.get("package_context", {}).get("package_evidence", ())


def _plain(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


def _id(kind: str, value: Any) -> str:
    digest = bytearray(hashlib.sha256(canonical_bytes({"kind": kind, "value": value})).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(digest)))


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _string(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise LocalContextAcquisitionError(f"{field_name} must be a non-empty string")
    return value.strip()


def _timestamp(value: Any) -> str:
    value = _string(value, "observed_at")
    try:
        from datetime import datetime

        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise LocalContextAcquisitionError("observed_at must be an RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise LocalContextAcquisitionError("observed_at must include an explicit UTC offset")
    return value


def _validate_refs(value: Any, field_name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        value = (value,)
    if not isinstance(value, (list, tuple)) or not value:
        raise LocalContextAcquisitionError(f"{field_name} must be a non-empty sequence")
    result = []
    for index, item in enumerate(value):
        try:
            validate_uuid_v4(item, field=f"{field_name}[{index}]")
        except ValueError as exc:
            raise LocalContextAcquisitionError(str(exc)) from exc
        result.append(str(item))
    if len(result) != len(set(result)):
        raise LocalContextAcquisitionError(f"{field_name} must not contain duplicates")
    return tuple(result)


def _under(path: Path, roots: Iterable[Path]) -> bool:
    return any(path == root or root in path.parents for root in roots)


def _relative(path: Path, root: Path) -> str:
    try:
        value = path.relative_to(root).as_posix()
    except ValueError as exc:
        raise LocalContextAcquisitionError(f"discovered path is outside root: {path}") from exc
    if not value or value.startswith("/") or any(part == ".." for part in Path(value).parts):
        raise LocalContextAcquisitionError(f"discovered path is unsafe: {path}")
    return value


def _property_lines(raw: bytes) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip().strip('"').strip("'")
        if key.strip() and value:
            result[key.strip()] = value
    return result


def _tag(element: ElementTree.Element) -> str:
    return element.tag.rsplit("}", 1)[-1]


class LocalContextAcquirer:
    """Discover local context without commands, network, or filesystem writes."""

    def __init__(self, policy: LocalContextPolicy | Mapping[str, Any] | None = None) -> None:
        self.policy = policy if isinstance(policy, LocalContextPolicy) else LocalContextPolicy.from_mapping(policy)

    def acquire(
        self,
        roots: Sequence[str | Path] | str | Path | Mapping[str, Any] | None = None,
        *,
        rootfs_roots: Sequence[str | Path] | str | Path | None = None,
        provenance: Mapping[str, Any] | None = None,
        evidence_reference_ids: Sequence[str] | str | None = None,
        observed_at: str = _DEFAULT_TIME,
    ) -> LocalContextResult:
        request: Mapping[str, Any] = roots if isinstance(roots, Mapping) else {}
        if request:
            roots = request.get("roots", request.get("rootfs_roots", request.get("allowed_roots")))
            provenance = request.get("provenance", provenance)
            evidence_reference_ids = request.get("evidence_reference_ids", request.get("evidence_references", evidence_reference_ids))
            observed_at = str(request.get("observed_at", observed_at))
        if roots is None:
            roots = rootfs_roots
        observed_at = _timestamp(observed_at)
        refs = _validate_refs(evidence_reference_ids, "evidence_reference_ids")
        try:
            requested_roots = self._normalise_roots(roots)
        except LocalContextAcquisitionError as exc:
            return self._blocked(str(exc), observed_at)
        if not requested_roots:
            return self._unknown(
                "LOCAL_ROOT_NOT_CONFIGURED",
                "no local context root was configured",
                observed_at,
            )

        files: dict[Path, tuple[Path, bytes, str]] = {}
        usage = {"files_read": 0, "bytes_read": 0, "scan_entries": 0, "records": 0, "truncated": False}
        sources: list[Mapping[str, Any]] = []
        errors: list[Mapping[str, Any]] = []
        warnings: list[Mapping[str, Any]] = []
        gaps: list[Mapping[str, Any]] = []
        try:
            for root in requested_roots:
                if not root.exists():
                    gaps.append(self._gap("local", "local.root", "UNKNOWN", "allowlisted root does not exist", str(root)))
                    continue
                if not root.is_dir() or root.is_symlink():
                    raise LocalContextAcquisitionError(f"allowlisted root is not a real directory: {root}")
                for current, directories, names in os.walk(root, topdown=True, followlinks=False):
                    current_path = Path(current)
                    directories[:] = sorted(name for name in directories if not (current_path / name).is_symlink())
                    usage["scan_entries"] += len(directories) + len(names)
                    if usage["scan_entries"] > self.policy.max_scan_entries:
                        raise LocalContextAcquisitionError("local discovery exceeds max_scan_entries")
                    for name in sorted(names):
                        path = current_path / name
                        if not self._interesting(path, root):
                            continue
                        read_path = path
                        if path.is_symlink():
                            resolved = path.resolve(strict=False)
                            if not _under(resolved, (root,)) or not resolved.exists() or not resolved.is_file():
                                raise LocalContextAcquisitionError(f"symlinked local source escapes the allowlist: {path}")
                            read_path = resolved
                        if usage["files_read"] >= self.policy.max_files:
                            raise LocalContextAcquisitionError("local discovery exceeds max_files")
                        data = self._read(read_path)
                        usage["files_read"] += 1
                        usage["bytes_read"] += len(data)
                        if usage["bytes_read"] > self.policy.max_total_bytes:
                            raise LocalContextAcquisitionError("local discovery exceeds max_total_bytes")
                        digest = _sha256(data)
                        files[path] = (root, data, digest)
                        sources.append({"kind": "file_path", "value": str(path), "content_sha256": digest, "size_bytes": len(data)})
        except LocalContextAcquisitionError as exc:
            return self._blocked(str(exc), observed_at, sources=sources, usage=usage)
        except OSError as exc:
            errors.append(self._error("SOURCE_UNAVAILABLE", str(exc), observed_at))

        lineage_base = dict(provenance) if isinstance(provenance, Mapping) else {}
        context = self._empty_inputs()
        for path in sorted(files, key=lambda item: str(item)):
            root, data, digest = files[path]
            relative = _relative(path, root)
            try:
                file_provenance, file_refs = self._lineage(lineage_base, root, path, digest, refs)
                self._parse_file(context, relative, path, data, file_provenance, file_refs, observed_at, warnings, errors)
            except (ElementTree.ParseError, UnicodeError, ValueError, LocalContextAcquisitionError) as exc:
                errors.append(self._error("PARSE_FAILED", f"cannot parse {path}: {exc}", observed_at))

        self._add_gaps(context, gaps, sources, observed_at)
        usage["records"] = self._record_count(context)
        if usage["records"] > self.policy.max_records:
            return self._blocked("local context records exceed max_records", observed_at, sources=sources, usage=usage)
        sources = sorted(sources, key=lambda item: str(item["value"]))
        gaps = sorted(gaps, key=lambda item: (str(item.get("provider", "")), str(item.get("predicate", "")), str(item.get("source_locator", ""))))
        warnings = sorted(warnings, key=lambda item: str(item.get("warning_id", "")))
        errors = sorted(errors, key=lambda item: str(item.get("error_id", "")))
        if errors and not any(self._record_count(context) for _ in (0,)):
            status = "UNKNOWN"
        elif errors or warnings or gaps:
            status = "PARTIAL" if self._record_count(context) else "UNKNOWN"
        else:
            status = "COLLECTED" if self._record_count(context) else "UNKNOWN"
        return LocalContextResult(status, context, tuple(sources), tuple(gaps), tuple(errors), tuple(warnings), usage)

    def _normalise_roots(self, roots: Any) -> tuple[Path, ...]:
        if roots is None:
            return ()
        if isinstance(roots, (str, Path)):
            roots = (roots,)
        if isinstance(roots, (bytes, bytearray)) or not isinstance(roots, Sequence):
            raise LocalContextAcquisitionError("roots must be a bounded sequence")
        allowed = tuple(Path(item).expanduser().resolve(strict=False) for item in self.policy.allowed_roots)
        if not allowed:
            raise LocalContextAcquisitionError("local discovery requires explicitly configured allowed_roots")
        result: list[Path] = []
        for raw in roots:
            if not isinstance(raw, (str, Path)):
                raise LocalContextAcquisitionError("local root must be a path")
            path = Path(raw).expanduser().resolve(strict=False)
            if not _under(path, allowed):
                raise LocalContextAcquisitionError(f"local root is outside the allowlist: {raw}")
            if path not in result:
                result.append(path)
        return tuple(sorted(result, key=str))

    def _interesting(self, path: Path, root: Path) -> bool:
        relative = _relative(path, root)
        name = path.name
        if name == "Dockerfile" or name.startswith("Dockerfile."):
            return True
        if name in _KNOWN_BUILD_FILES or relative in _KNOWN_PACKAGE_FILES or relative in _KNOWN_RUNTIME_FILES:
            return True
        if relative.startswith("etc/apt/sources.list.d/") and name.endswith(".list"):
            return True
        if relative.startswith("etc/yum.repos.d/") and name.endswith(".repo"):
            return True
        if name == "release" and ("/jvm/" in f"/{relative}" or relative.startswith("usr/lib/jvm/")):
            return True
        return False

    def _read(self, path: Path) -> bytes:
        size = path.stat().st_size
        if size > self.policy.max_file_bytes:
            raise LocalContextAcquisitionError(f"local source exceeds max_file_bytes: {path}")
        with path.open("rb") as stream:
            data = stream.read(self.policy.max_file_bytes + 1)
        if len(data) > self.policy.max_file_bytes:
            raise LocalContextAcquisitionError(f"local source exceeds max_file_bytes: {path}")
        return data

    def _lineage(self, base: Mapping[str, Any], root: Path, path: Path, digest: str, refs: tuple[str, ...]) -> tuple[dict[str, Any], tuple[str, ...]]:
        values: dict[str, str] = {}
        for field_name in _UUID_FIELDS:
            value = base.get(field_name)
            if value is not None:
                try:
                    validate_uuid_v4(value, field=f"provenance.{field_name}")
                except ValueError as exc:
                    raise LocalContextAcquisitionError(str(exc)) from exc
                values[field_name] = str(value)
        values.setdefault("source_identity_id", _id("source", {"root": str(root)}))
        values.setdefault("acquisition_event_id", _id("acquisition", {"root": str(root), "observed_at": base.get("observed_at", _DEFAULT_TIME)}))
        values["snapshot_identity_id"] = _id("snapshot", {"path": str(path), "digest": digest, "acquisition": values["acquisition_event_id"]})
        values["content_identity_id"] = _id("content", {"sha256": digest})
        values["locator"] = {"kind": "file_path", "value": str(path)}
        evidence = refs or (_id("evidence", {"path": str(path), "digest": digest}),)
        return values, evidence

    @staticmethod
    def _empty_inputs() -> dict[str, Any]:
        return {
            "dependency_graph": {"declarations": [], "resolutions": [], "installation_origins": [], "components": [], "edges": []},
            "build_context": {"dockerfile_records": [], "build_stage_records": [], "build_command_records": [], "build_result_records": [], "dependency_declaration_records": [], "base_image_lineage_records": []},
            "runtime_observation": {"process_records": [], "library_records": [], "endpoint_records": [], "runtime_identity_records": [], "component_usage_records": [], "filesystem_presence_records": []},
            "package_context": {"package_evidence": []},
        }

    def _parse_file(self, context: dict[str, Any], relative: str, path: Path, data: bytes, provenance: Mapping[str, Any], refs: tuple[str, ...], observed_at: str, warnings: list[Mapping[str, Any]], errors: list[Mapping[str, Any]]) -> None:
        common = {"provenance": dict(provenance), "evidence_reference_ids": list(refs), "observed_at": observed_at}
        if path.name == "pom.xml":
            self._parse_pom(context, relative, data, common)
        elif path.name in {"build.gradle", "build.gradle.kts"}:
            self._parse_gradle(context, relative, data, common)
        elif path.name == "Dockerfile" or path.name.startswith("Dockerfile."):
            self._parse_dockerfile(context, relative, data, common)
        elif relative in _KNOWN_PACKAGE_FILES or relative.startswith("etc/apt/sources.list.d/") or relative.startswith("etc/yum.repos.d/"):
            self._parse_package(context, relative, data, common, warnings)
        if relative in _KNOWN_RUNTIME_FILES or path.name == "release":
            self._parse_runtime(context, relative, data, common)

    def _parse_pom(self, context: dict[str, Any], relative: str, data: bytes, common: Mapping[str, Any]) -> None:
        lowered = data.decode("utf-8", "ignore").casefold()
        if any(token in lowered for token in ("<!doctype", "<!entity", "system \"", "public \"")):
            raise LocalContextAcquisitionError("POM DTD/entity content is not accepted")
        root = ElementTree.fromstring(data)
        for index, dependency in enumerate(element for element in root.iter() if _tag(element) == "dependency"):
            fields = {_tag(child): (child.text or "").strip() for child in list(dependency) if child.text and _tag(child) in {"groupId", "artifactId", "version", "scope"}}
            group, artifact = fields.get("groupId"), fields.get("artifactId")
            if not group or not artifact:
                continue
            ref = _id("dependency", {"path": relative, "group": group, "artifact": artifact, "index": index})
            name = f"{group}:{artifact}"
            record = {"dependency_ref": ref, "name": name, "declaration_source": {"locator": dict(common["provenance"]["locator"]), "kind": "maven-pom", "path": relative}, **dict(common)}
            if fields.get("version"):
                record["constraint"] = fields["version"]
            context["dependency_graph"]["declarations"].append(record)
            component = {"component_ref": ref, "name": name, "ecosystem": "maven", "location": relative, **dict(common)}
            if fields.get("version"):
                component["version"] = fields["version"]
            context["dependency_graph"]["components"].append(component)
            context["build_context"]["dependency_declaration_records"].append({"ecosystem": "maven", "name": name, "location": relative, **dict(common), **({"version": fields["version"]} if fields.get("version") else {})})

    def _parse_gradle(self, context: dict[str, Any], relative: str, data: bytes, common: Mapping[str, Any]) -> None:
        text = data.decode("utf-8", "replace")
        pattern = re.compile(r"\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|classpath)\s*(?:\(\s*)?[\"']([^\"']+)[\"']")
        for index, coordinate in enumerate(pattern.findall(text)):
            parts = coordinate.split(":")
            name = ":".join(parts[:2]) if len(parts) >= 2 else coordinate
            version = parts[2] if len(parts) >= 3 and parts[2] else None
            ref = _id("dependency", {"path": relative, "coordinate": coordinate, "index": index})
            record = {"dependency_ref": ref, "name": name, "declaration_source": {"locator": dict(common["provenance"]["locator"]), "kind": "gradle", "path": relative}, **dict(common)}
            if version:
                record["constraint"] = version
            context["dependency_graph"]["declarations"].append(record)
            component = {"component_ref": ref, "name": name, "ecosystem": "maven", "location": relative, **dict(common)}
            if version:
                component["version"] = version
            context["dependency_graph"]["components"].append(component)
            context["build_context"]["dependency_declaration_records"].append({"ecosystem": "maven", "name": name, "location": relative, **dict(common), **({"version": version} if version else {})})

    def _parse_dockerfile(self, context: dict[str, Any], relative: str, data: bytes, common: Mapping[str, Any]) -> None:
        context["build_context"]["dockerfile_records"].append({"path": relative, **dict(common)})
        stage: str | None = None
        for line in data.decode("utf-8", "replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            match = re.match(r"FROM\s+(\S+)(?:\s+AS\s+(\S+))?", line, re.I)
            if match:
                image, stage_name = match.groups()
                stage = stage_name or f"stage-{len(context['build_context']['build_stage_records'])}"
                context["build_context"]["build_stage_records"].append({"stage": stage, "from_image": image, **dict(common)})
                lineage = {"stage": stage, "image_reference": image.split("@", 1)[0], **dict(common)}
                if "@sha256:" in image:
                    lineage["image_digest"] = image.rsplit("@", 1)[1]
                context["build_context"]["base_image_lineage_records"].append(lineage)
                continue
            match = re.match(r"RUN\s+(.+)", line, re.I)
            if match:
                context["build_context"]["build_command_records"].append({"stage": stage or "default", "command": match.group(1), **dict(common)})

    def _parse_package(self, context: dict[str, Any], relative: str, data: bytes, common: Mapping[str, Any], warnings: list[Mapping[str, Any]]) -> None:
        if relative.endswith("/sources.list") or relative.endswith("/repositories") or relative.startswith("etc/apt/sources.list.d/") or relative.startswith("etc/yum.repos.d/"):
            context.setdefault("package_repositories", []).extend(line.strip() for line in data.decode("utf-8", "replace").splitlines() if line.strip() and not line.lstrip().startswith("#"))
            return
        records: list[dict[str, Any]] = []
        if relative.endswith("/dpkg/status"):
            for block in re.split(r"\n\s*\n", data.decode("utf-8", "replace")):
                values = dict(re.findall(r"^([^:]+):\s*(.*)$", block, flags=re.M))
                if values.get("Status") == "install ok installed" and values.get("Package"):
                    records.append({"name": values["Package"], "version": values.get("Version"), "manager": "dpkg"})
        elif relative.endswith("/apk/db/installed"):
            for block in re.split(r"\n\s*\n", data.decode("utf-8", "replace")):
                values = dict(re.findall(r"^([A-Za-z]):\s*(.*)$", block, flags=re.M))
                if values.get("P"):
                    records.append({"name": values["P"], "version": values.get("V"), "manager": "apk"})
        elif relative.endswith(("packages.json", "rpmdb.json")):
            import json

            value = json.loads(data.decode("utf-8"))
            rows = value.get("packages", value.get("records", ())) if isinstance(value, Mapping) else value
            if not isinstance(rows, list):
                raise LocalContextAcquisitionError("RPM JSON package database must contain a list")
            records = [{"name": row.get("name"), "version": row.get("version"), "manager": "rpm"} for row in rows if isinstance(row, Mapping) and row.get("name")]
        elif relative.endswith(("/packages", "rpmdb.sqlite", "rpmdb.sqlite3")):
            warnings.append(self._warning("UNKNOWN_VALUE", "RPM database was found but no safe parser is available", common["observed_at"], relative))
        repository = next(iter(context.get("package_repositories", ())), None)
        for record in records:
            if repository:
                record["repository"] = repository
            record.update(common)
            context["package_context"]["package_evidence"].append(record)

    def _parse_runtime(self, context: dict[str, Any], relative: str, data: bytes, common: Mapping[str, Any]) -> None:
        if relative == "etc/os-release":
            values = _property_lines(data)
            if values:
                record = {"runtime_name": values.get("PRETTY_NAME", values.get("ID", "os")), "runtime_version": values.get("VERSION_ID"), **dict(common)}
                context["runtime_observation"]["runtime_identity_records"].append(record)
        elif relative.startswith("usr/lib/jvm/") and relative.endswith("/release"):
            values = _property_lines(data)
            if values.get("JAVA_VERSION"):
                context["runtime_observation"]["runtime_identity_records"].append({"runtime_name": "java", "runtime_version": values["JAVA_VERSION"], **dict(common)})
        elif relative == "proc/1/cmdline":
            command_line = data.replace(b"\x00", b" ").decode("utf-8", "replace").strip()
            if command_line:
                context["runtime_observation"]["process_records"].append({"name": Path(command_line.split()[0]).name, "command_line": command_line, **dict(common)})

    def _add_gaps(self, context: Mapping[str, Any], gaps: list[Mapping[str, Any]], sources: Sequence[Mapping[str, Any]], observed_at: str) -> None:
        checks = (
            ("dependency-graph", "dependency.graph", "dependency", bool(context["dependency_graph"]["declarations"]), "no dependency declaration was discovered"),
            ("build-context", "dockerfile.path", "resource", bool(context["build_context"]["dockerfile_records"]), "no Dockerfile was discovered"),
            ("runtime-observation", "runtime.version", "container", bool(context["runtime_observation"]["runtime_identity_records"]), "no readable runtime metadata was discovered"),
            ("package-context", "package.installed_version", "component", bool(context["package_context"]["package_evidence"]), "no readable package database was discovered"),
        )
        for provider, predicate, subject_type, found, reason in checks:
            if not found:
                gaps.append(self._gap(provider, predicate, "UNKNOWN", reason, str(sources[0]["value"]) if sources else "local"))
        if not context["runtime_observation"]["runtime_identity_records"]:
            gaps.append(self._gap("runtime-observation", "container.identifier", "container", "local filesystem metadata does not establish a container identifier", "local"))

    @staticmethod
    def _record_count(context: Mapping[str, Any]) -> int:
        return sum(len(value) for group in context.values() if isinstance(group, Mapping) for value in group.values() if isinstance(value, list))

    @staticmethod
    def _gap(provider: str, predicate: str, status: str, reason: str, source: str) -> Mapping[str, Any]:
        return {"provider": provider, "predicate": predicate, "subject_type": "unknown", "status": status, "reason": reason, "source_locator": source}

    @staticmethod
    def _warning(code: str, message: str, observed_at: str, source: str) -> Mapping[str, Any]:
        return {"warning_id": _id("warning", {"code": code, "message": message, "source": source}), "code": code, "message": message, "occurred_at": observed_at, "source_locator": source}

    @staticmethod
    def _error(code: str, message: str, observed_at: str) -> Mapping[str, Any]:
        return {"error_id": _id("error", {"code": code, "message": message}), "code": code, "message": message, "severity": "error", "occurred_at": observed_at}

    def _unknown(self, code: str, message: str, observed_at: str) -> LocalContextResult:
        return LocalContextResult("UNKNOWN", self._empty_inputs(), (), ({"provider": "local-context", "predicate": "local.context", "subject_type": "resource", "status": "UNKNOWN", "reason": message, "source_locator": "local"},), (), (self._warning("UNKNOWN_VALUE", message, observed_at, "local"),), {"files_read": 0, "bytes_read": 0, "scan_entries": 0, "records": 0, "truncated": False})

    def _blocked(self, message: str, observed_at: str, *, sources: Sequence[Mapping[str, Any]] = (), usage: Mapping[str, int] | None = None) -> LocalContextResult:
        return LocalContextResult("BLOCKED", self._empty_inputs(), tuple(sorted(sources, key=lambda item: str(item["value"]))), (), (self._error("POLICY_BLOCKED", message, observed_at),), (), dict(usage or {"files_read": 0, "bytes_read": 0, "scan_entries": 0, "records": 0, "truncated": True}))


def acquire_local_context(
    roots: Sequence[str | Path] | str | Path | Mapping[str, Any] | None = None,
    *,
    policy: LocalContextPolicy | Mapping[str, Any] | None = None,
    **kwargs: Any,
) -> LocalContextResult:
    """Convenience entry point for automatic task planners and tests."""

    return LocalContextAcquirer(policy).acquire(roots, **kwargs)


LocalContextAcquisition = LocalContextAcquirer


__all__ = [
    "LocalContextAcquisition",
    "LocalContextAcquisitionError",
    "LocalContextAcquirer",
    "LocalContextPolicy",
    "LocalContextResult",
    "acquire_local_context",
]
