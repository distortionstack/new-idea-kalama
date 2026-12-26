"""Bounded, read-only OS package evidence acquisition.

This module deliberately stops at acquisition.  It does not invoke a package
manager, install anything, mutate a rootfs, or create identity records.  The
two output collections are shaped for the existing ``package-context`` and
``candidate-availability`` providers; callers still bind the returned records
to their registered component/candidate/resource identities.
"""

from __future__ import annotations

import hashlib
import json
import re
import gzip
import lzma
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID


_OBSERVED_AT = "1970-01-01T00:00:00Z"
_MANAGERS = frozenset({"dpkg", "apk", "rpm"})
_ERROR_CODES = frozenset({"SOURCE_UNAVAILABLE", "ACQUISITION_FAILED", "PARSE_FAILED", "POLICY_BLOCKED"})
_WARNING_CODES = frozenset({"PARTIAL_RESULT", "UNKNOWN_VALUE", "UNTRUSTED_SOURCE"})


class PackageAcquisitionError(ValueError):
    """Invalid acquisition request or malformed package metadata."""


class _Blocked(PermissionError):
    pass


class _Unavailable(FileNotFoundError):
    pass


class _LimitExceeded(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class PackageAcquisitionPolicy:
    """Explicit local/network allowlists and conservative resource ceilings."""

    allowed_roots: tuple[str, ...] = ()
    allowed_http_hosts: tuple[str, ...] = ()
    max_file_bytes: int = 4 * 1024 * 1024
    max_packages: int = 1000
    max_candidates: int = 100
    max_network_requests: int = 4
    max_download_bytes: int = 8 * 1024 * 1024
    timeout_seconds: float = 3.0

    def __post_init__(self) -> None:
        roots = tuple(sorted({str(Path(item).expanduser().resolve(strict=False)) for item in self.allowed_roots}))
        hosts = tuple(sorted({str(item).strip().lower() for item in self.allowed_http_hosts if str(item).strip()}))
        object.__setattr__(self, "allowed_roots", roots)
        object.__setattr__(self, "allowed_http_hosts", hosts)
        for name in (
            "max_file_bytes",
            "max_packages",
            "max_candidates",
            "max_network_requests",
            "max_download_bytes",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if isinstance(self.timeout_seconds, bool) or not isinstance(self.timeout_seconds, (int, float)) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")

    @property
    def allowed_local_roots(self) -> tuple[str, ...]:
        """Compatibility name used by acquisition callers."""

        return self.allowed_roots

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | None) -> "PackageAcquisitionPolicy":
        if value is None:
            return cls()
        if not isinstance(value, Mapping):
            raise TypeError("package acquisition policy must be a mapping")
        roots = value.get("allowed_roots", value.get("allowed_local_roots", value.get("allowlisted_roots", ())))
        hosts = value.get("allowed_http_hosts", value.get("allowlisted_http_hosts", ()))
        if isinstance(roots, (str, bytes)):
            roots = (str(roots),)
        if isinstance(hosts, (str, bytes)):
            hosts = (str(hosts),)
        return cls(
            allowed_roots=tuple(roots or ()),
            allowed_http_hosts=tuple(hosts or ()),
            **{
                name: value[name]
                for name in (
                    "max_file_bytes",
                    "max_packages",
                    "max_candidates",
                    "max_network_requests",
                    "max_download_bytes",
                    "timeout_seconds",
                )
                if name in value
            },
        )


@dataclass(frozen=True, slots=True)
class PackageAcquisitionRequest:
    """Input accepted by :class:`PackageAcquirer`.

    Paths are not trusted merely because they appear in this object.  Every
    local path is checked against ``PackageAcquisitionPolicy.allowed_roots``.
    """

    package_name: str | None = None
    rootfs: str | None = None
    package_db: str | None = None
    package_manager: str | None = None
    repository_metadata_paths: tuple[str, ...] = ()
    candidate_metadata_paths: tuple[str, ...] = ()
    candidate_urls: tuple[str, ...] = ()
    candidate_version: str | None = None
    identity_refs: Mapping[str, Any] = field(default_factory=dict)
    provenance: Mapping[str, Any] | None = None
    evidence_reference_ids: tuple[str, ...] = ()
    observed_at: str = _OBSERVED_AT

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "PackageAcquisitionRequest":
        if not isinstance(value, Mapping):
            raise TypeError("package acquisition request must be a mapping")
        def _paths(*names: str) -> tuple[str, ...]:
            raw: Any = ()
            for name in names:
                if name in value:
                    raw = value[name]
                    break
            if raw is None:
                return ()
            if isinstance(raw, (str, bytes)):
                return (str(raw),)
            if not isinstance(raw, Sequence):
                raise TypeError(f"{names[0]} must be a sequence")
            return tuple(str(item) for item in raw)

        identity_refs = value.get("identity_refs", {})
        if not isinstance(identity_refs, Mapping):
            raise TypeError("identity_refs must be a mapping")
        evidence = value.get("evidence_reference_ids", value.get("evidence_references", ()))
        if isinstance(evidence, str):
            evidence = (evidence,)
        return cls(
            package_name=value.get("package_name", value.get("name")),
            rootfs=value.get("rootfs"),
            package_db=value.get("package_db"),
            package_manager=value.get("package_manager", value.get("manager")),
            repository_metadata_paths=_paths("repository_metadata_paths", "repository_paths"),
            candidate_metadata_paths=_paths("candidate_metadata_paths", "candidate_paths"),
            candidate_urls=_paths("candidate_urls", "candidate_metadata_urls"),
            candidate_version=value.get("candidate_version", value.get("fixed_version")),
            identity_refs=dict(identity_refs),
            provenance=value.get("provenance"),
            evidence_reference_ids=tuple(str(item) for item in (evidence or ())),
            observed_at=str(value.get("observed_at", _OBSERVED_AT)),
        )


def _uuid(seed: Any) -> str:
    digest = bytearray(hashlib.sha256(_canonical(seed)).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(digest)))


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _non_empty(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PackageAcquisitionError(f"{field_name} must be a non-empty string")
    return value.strip()


def _manager(value: Any) -> str:
    value = _non_empty(value, "package_manager").lower()
    aliases = {"deb": "dpkg", "debian": "dpkg", "apt": "dpkg", "apk-tools": "apk", "rpm-family": "rpm"}
    value = aliases.get(value, value)
    if value not in _MANAGERS:
        raise PackageAcquisitionError(f"unsupported package manager: {value}")
    return value


def _uuid_or_none(value: Any) -> str | None:
    try:
        parsed = UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        return None
    if parsed.version != 4:
        return None
    return str(parsed)


def _under(path: Path, roots: Iterable[Path]) -> bool:
    return any(path == root or root in path.parents for root in roots)


def _control_records(text: str) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    for block in re.split(r"\n\s*\n", text.replace("\r\n", "\n")):
        record: dict[str, str] = {}
        current: str | None = None
        for line in block.splitlines():
            if line.startswith((" ", "\t")) and current:
                record[current] += "\n" + line[1:]
                continue
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            if key.strip():
                current = key.strip()
                record[current] = value.strip()
        if record:
            records.append(record)
    return records


def _split_versions(value: Any) -> list[str]:
    if isinstance(value, str):
        return [item for item in re.split(r"[\s,]+", value.strip()) if item]
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return [_non_empty(item, "candidate version") for item in value]
    return []


def _debian_part_compare(left: str, right: str) -> int:
    """Compare Debian upstream/revision parts using dpkg's ordering rules."""
    i = j = 0
    while i < len(left) or j < len(right):
        while (i < len(left) and not left[i].isdigit()) or (j < len(right) and not right[j].isdigit()):
            a = left[i] if i < len(left) and not left[i].isdigit() else ""
            b = right[j] if j < len(right) and not right[j].isdigit() else ""
            def order(char: str) -> int:
                if char == "~":
                    return -1
                if not char:
                    return 0
                if char.isalpha():
                    return ord(char)
                return ord(char) + 256
            if order(a) != order(b):
                return -1 if order(a) < order(b) else 1
            if a:
                i += 1
            if b:
                j += 1
        while i < len(left) and left[i] == "0":
            i += 1
        while j < len(right) and right[j] == "0":
            j += 1
        a_start, b_start = i, j
        while i < len(left) and left[i].isdigit():
            i += 1
        while j < len(right) and right[j].isdigit():
            j += 1
        a_digits, b_digits = left[a_start:i], right[b_start:j]
        if len(a_digits) != len(b_digits):
            return -1 if len(a_digits) < len(b_digits) else 1
        if a_digits != b_digits:
            return -1 if a_digits < b_digits else 1
    return 0


def _debian_version_compare(left: str, right: str) -> int:
    """Compare Debian package versions without lexicographic shortcuts."""
    def parts(value: str) -> tuple[int, str, str]:
        epoch = 0
        if ":" in value:
            raw_epoch, value = value.split(":", 1)
            if raw_epoch.isdigit():
                epoch = int(raw_epoch)
            else:
                value = f"{raw_epoch}:{value}"
        upstream, separator, revision = value.rpartition("-")
        if not separator:
            upstream, revision = value, "0"
        return epoch, upstream, revision

    left_epoch, left_upstream, left_revision = parts(left)
    right_epoch, right_upstream, right_revision = parts(right)
    if left_epoch != right_epoch:
        return -1 if left_epoch < right_epoch else 1
    upstream_order = _debian_part_compare(left_upstream, right_upstream)
    return upstream_order or _debian_part_compare(left_revision, right_revision)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req: Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise _Blocked("HTTP redirects are not permitted for package acquisition")


class PackageAcquirer:
    """Acquire package context and candidate availability using bounded reads."""

    def __init__(self, policy: PackageAcquisitionPolicy | Mapping[str, Any] | None = None) -> None:
        self.policy = policy if isinstance(policy, PackageAcquisitionPolicy) else PackageAcquisitionPolicy.from_mapping(policy)
        self._usage = {"local_bytes": 0, "network_requests": 0, "download_bytes": 0, "packages": 0, "candidates": 0}

    def acquire(self, request: PackageAcquisitionRequest | Mapping[str, Any]) -> dict[str, Any]:
        self._usage = {"local_bytes": 0, "network_requests": 0, "download_bytes": 0, "packages": 0, "candidates": 0}
        req = request if isinstance(request, PackageAcquisitionRequest) else PackageAcquisitionRequest.from_mapping(request)
        if req.package_name is not None:
            _non_empty(req.package_name, "package_name")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T.*(?:Z|[+-]\d{2}:\d{2})", req.observed_at):
            raise PackageAcquisitionError("observed_at must be an RFC 3339 timestamp")
        installed: list[dict[str, Any]] = []
        candidates: list[dict[str, Any]] = []
        warnings: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        gaps: list[dict[str, Any]] = []
        sources: list[dict[str, Any]] = []
        detected: list[str] = []

        try:
            dbs = self._database_paths(req)
        except _Blocked as exc:
            errors.append(self._error("POLICY_BLOCKED", str(exc), req))
            return self._result("BLOCKED", installed, candidates, warnings, errors, gaps, sources, detected)
        except _Unavailable as exc:
            errors.append(self._error("SOURCE_UNAVAILABLE", str(exc), req))
            dbs = []

        if not dbs:
            gaps.append({"predicate": "package.installed_version", "subject_type": "component", "reason": "package database unavailable"})
            warnings.append(self._warning("UNKNOWN_VALUE", "no allowlisted dpkg/apk/rpm database was found", req))
        for manager, path in dbs:
            detected.append(manager)
            try:
                data, digest = self._read_local(path)
                source = self._source(path, "file_path", digest, len(data))
                sources.append(source)
                rows, parse_warnings = self._parse_database(manager, path, data, req.package_name)
                warnings.extend(self._warnings(parse_warnings, req, source))
                for row in rows:
                    if self._usage["packages"] >= self.policy.max_packages:
                        warnings.append(self._warning("PARTIAL_RESULT", "installed package records were truncated at max_packages", req, {"truncated": True}))
                        break
                    installed.append(self._record(row, manager, source, req))
                    self._usage["packages"] += 1
            except _Unavailable as exc:
                errors.append(self._error("SOURCE_UNAVAILABLE", str(exc), req))
            except _LimitExceeded as exc:
                errors.append(self._error("POLICY_BLOCKED", str(exc), req))
            except (OSError, UnicodeError, ValueError) as exc:
                errors.append(self._error("PARSE_FAILED", f"cannot parse {path}: {exc}", req))

        repositories = self._repositories(req, warnings, errors, sources)
        if repositories:
            for row in installed:
                if "repository" not in row:
                    row["repository"] = repositories[0] if len(repositories) == 1 else None
                row["repositories"] = list(repositories)

        candidate_sources = list(req.candidate_metadata_paths) + list(req.candidate_urls)
        if not candidate_sources:
            gaps.append({"predicate": "package.available_version", "subject_type": "candidate", "reason": "candidate metadata source unavailable"})
            warnings.append(self._warning("UNKNOWN_VALUE", "no allowlisted candidate metadata source was configured", req))
        for raw_source in candidate_sources:
            try:
                data, locator_kind, locator_value, digest = self._candidate_source(raw_source)
                source = self._source(locator_value, locator_kind, digest, len(data))
                sources.append(source)
                rows = self._parse_candidate_metadata(data, req.package_name, source.get("source"))
                if not rows:
                    rows = [{"name": req.package_name, "versions": [], "package_found": False, "repository": self._repository_for_source(source)}]
                for row in rows:
                    if self._usage["candidates"] >= self.policy.max_candidates:
                        warnings.append(self._warning("PARTIAL_RESULT", "candidate records were truncated at max_candidates", req, {"truncated": True}))
                        break
                    row_name = row.get("name") or req.package_name
                    if req.package_name and row_name and row_name != req.package_name:
                        continue
                    versions = sorted(set(_split_versions(row.get("versions", row.get("version", ())))))
                    if req.candidate_version:
                        if (req.package_manager or next((item.get("manager") for item in installed if item.get("manager")), "")) == "dpkg":
                            versions = [version for version in versions if _debian_version_compare(version, req.candidate_version) >= 0]
                        else:
                            versions = [version for version in versions if version == req.candidate_version]
                    repo = row.get("repository") or self._repository_for_source(source)
                    if versions:
                        for version in versions:
                            if self._usage["candidates"] >= self.policy.max_candidates:
                                warnings.append(self._warning("PARTIAL_RESULT", "candidate records were truncated at max_candidates", req, {"truncated": True}))
                                break
                            candidates.append(self._record({"name": row_name, "available_version": version, "version_available": True, "package_available": True, "repository": repo}, "candidate", source, req))
                            self._usage["candidates"] += 1
                    else:
                        candidates.append(self._record({"name": row_name, "version_available": False, "package_available": bool(row.get("package_found", bool(row_name))), "repository": repo}, "candidate", source, req))
                        self._usage["candidates"] += 1
            except _Blocked as exc:
                errors.append(self._error("POLICY_BLOCKED", str(exc), req))
            except _Unavailable as exc:
                errors.append(self._error("SOURCE_UNAVAILABLE", str(exc), req))
            except _LimitExceeded as exc:
                errors.append(self._error("POLICY_BLOCKED", str(exc), req))
            except (OSError, UnicodeError, ValueError, json.JSONDecodeError) as exc:
                errors.append(self._error("PARSE_FAILED", f"cannot parse candidate metadata {raw_source}: {exc}", req))

        if installed and candidates and not warnings and not errors:
            status = "COLLECTED"
        elif installed or candidates:
            status = "PARTIAL"
        elif any(item["code"] == "POLICY_BLOCKED" for item in errors):
            status = "BLOCKED"
        else:
            status = "UNKNOWN"
        installed.sort(key=lambda item: (item.get("name", ""), item.get("version", ""), item["provenance"]["locator"]["value"]))
        candidates.sort(key=lambda item: (item.get("name", ""), item.get("available_version", ""), item["provenance"]["locator"]["value"]))
        return self._result(status, installed, candidates, warnings, errors, gaps, sources, sorted(set(detected)), req=req)

    collect = acquire

    def _result(self, status: str, installed: list[dict[str, Any]], candidates: list[dict[str, Any]], warnings: list[dict[str, Any]], errors: list[dict[str, Any]], gaps: list[dict[str, Any]], sources: list[dict[str, Any]], detected: list[str], *, req: PackageAcquisitionRequest | None = None) -> dict[str, Any]:
        return {
            "status": status,
            "package_context": list(installed),
            "installed_facts": list(installed),
            "availability": list(candidates),
            "candidate_availability": list(candidates),
            "warnings": sorted(warnings, key=lambda item: item["warning_id"]),
            "errors": sorted(errors, key=lambda item: item["error_id"]),
            "gaps": sorted(gaps, key=lambda item: (item["predicate"], item["reason"])),
            "sources": sorted(sources, key=lambda item: (item["kind"], item["source"])),
            "collection_metadata": {
                "read_only": True,
                "execution_performed": False,
                "detected_package_managers": detected,
                "resource_usage": dict(self._usage),
                "candidate_source_count": len(candidates),
                "installed_fact_count": len(installed),
            },
        }

    def _database_paths(self, req: PackageAcquisitionRequest) -> list[tuple[str, Path]]:
        roots = self._roots()
        paths: list[Path] = []
        if req.package_db:
            paths.append(self._local(req.package_db, roots))
        if req.rootfs:
            root = self._local(req.rootfs, roots, directory=True)
            for relative in ("var/lib/dpkg/status", "lib/apk/db/installed", "var/lib/apk/db/installed", "var/lib/rpm/Packages", "var/lib/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite3"):
                candidate = root / relative
                if candidate.exists() and candidate.is_file():
                    paths.append(self._local(str(candidate), roots))
        unique: list[Path] = []
        for path in paths:
            if path not in unique:
                unique.append(path)
        result: list[tuple[str, Path]] = []
        for path in unique:
            name = path.name.lower()
            manager = "dpkg" if name == "status" and "dpkg" in str(path) else "apk" if name == "installed" and "/apk/" in str(path) else "rpm" if ("rpm" in str(path) or name.startswith("packages")) else _manager(req.package_manager) if req.package_manager else None
            if manager is None:
                raise PackageAcquisitionError(f"cannot identify package database: {path}")
            result.append((manager, path))
        if req.package_manager and result and any(manager != _manager(req.package_manager) for manager, _ in result):
            raise PackageAcquisitionError("package_manager does not match detected database")
        return result

    def _roots(self) -> tuple[Path, ...]:
        return tuple(Path(item).resolve(strict=False) for item in self.policy.allowed_roots)

    def _local(self, raw: str, roots: tuple[Path, ...], *, directory: bool = False) -> Path:
        raw_path = Path(raw).expanduser()
        if raw_path.is_symlink():
            raise _Blocked(f"symlinked package source is not permitted: {raw}")
        path = raw_path.resolve(strict=False)
        if not roots or not _under(path, roots):
            raise _Blocked(f"local path is outside the allowlist: {raw}")
        if directory and path.exists() and not path.is_dir():
            raise _Blocked(f"allowlisted rootfs is not a directory: {raw}")
        if path.is_symlink():
            raise _Blocked(f"symlinked package source is not permitted: {raw}")
        if not path.exists():
            raise _Unavailable(f"allowlisted package source does not exist: {raw}")
        return path

    def _read_local(self, path: Path) -> tuple[bytes, str]:
        size = path.stat().st_size
        if size > self.policy.max_file_bytes:
            raise _LimitExceeded(f"local package source exceeds max_file_bytes: {path}")
        data = path.read_bytes()
        self._usage["local_bytes"] += len(data)
        return data, _sha256(data)

    def _source(self, source: str, kind: str, digest: str, size_bytes: int) -> dict[str, Any]:
        descriptor = {"kind": kind, "source": str(source)}
        return {
            **descriptor,
            # Keep descriptor identity separate from the digest of downloaded
            # bytes; only content_sha256 may identify the content object.
            "descriptor_sha256": _sha256(_canonical(descriptor)),
            "content_sha256": digest,
            "size_bytes": size_bytes,
        }

    def _parse_database(self, manager: str, path: Path, data: bytes, package_name: str | None) -> tuple[list[dict[str, Any]], list[str]]:
        if manager == "dpkg":
            rows = []
            for record in _control_records(data.decode("utf-8", "replace")):
                if record.get("Status") and record["Status"] != "install ok installed":
                    continue
                name = record.get("Package")
                if not name or (package_name and name != package_name):
                    continue
                rows.append({"name": name, "version": record.get("Version"), "architecture": record.get("Architecture"), "source": record.get("Source")})
            return rows, []
        if manager == "apk":
            rows = []
            for record in _control_records(data.decode("utf-8", "replace")):
                name, version = record.get("P"), record.get("V")
                if not name or (package_name and name != package_name):
                    continue
                rows.append({"name": name, "version": version, "architecture": record.get("A"), "source": record.get("o")})
            return rows, []
        if path.suffix.lower() in {".json", ".jsonl"} or path.name.lower() in {"rpmdb.json", "packages.json"}:
            return self._parse_json_package_rows(data, package_name), []
        if data[:2] == b"{\x00" or b"SQLite format 3" in data[:32]:
            return [], ["rpm database is detected but its binary record format is not safely parseable without rpm tooling"]
        return [], ["rpm database is detected but no supported read-only export format was provided"]

    def _parse_json_package_rows(self, data: bytes, package_name: str | None) -> list[dict[str, Any]]:
        value = json.loads(data.decode("utf-8"))
        if isinstance(value, Mapping):
            value = value.get("packages", value.get("records", value.get("items", [value])))
        if not isinstance(value, list):
            raise ValueError("package JSON must contain a list")
        rows = []
        for raw in value:
            if not isinstance(raw, Mapping):
                raise ValueError("package JSON records must be objects")
            name = raw.get("name", raw.get("package", raw.get("Package")))
            if not isinstance(name, str) or (package_name and name != package_name):
                continue
            version = raw.get("version", raw.get("Version"))
            release = raw.get("release", raw.get("Release"))
            if version and release and release not in str(version):
                version = f"{version}-{release}"
            rows.append({"name": name, "version": version, "architecture": raw.get("arch", raw.get("Architecture")), "source": raw.get("repository", raw.get("repo"))})
        return rows

    def _repositories(self, req: PackageAcquisitionRequest, warnings: list[dict[str, Any]], errors: list[dict[str, Any]], sources: list[dict[str, Any]]) -> list[str]:
        paths = list(req.repository_metadata_paths)
        if req.rootfs:
            try:
                root = self._local(req.rootfs, self._roots(), directory=True)
            except _Unavailable:
                root = None
            if root is not None:
                paths.extend(str(root / relative) for relative in ("etc/apt/sources.list", "etc/apk/repositories"))
                paths.extend(str(path) for path in sorted((root / "etc/apt/sources.list.d").glob("*.list")) if path.is_file())
        result: set[str] = set()
        for raw in paths:
            try:
                path = self._local(raw, self._roots())
                data, digest = self._read_local(path)
                sources.append(self._source(str(path), "file_path", digest, len(data)))
                for line in data.decode("utf-8", "replace").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line.startswith(("deb ", "deb-src ")):
                        parts = line.split()
                        if len(parts) > 1 and urlparse(parts[1]).scheme:
                            result.add(parts[1].rstrip("/"))
                    elif line.startswith(("http://", "https://")):
                        result.add(line.rstrip("/"))
            except _Unavailable:
                continue
            except _Blocked as exc:
                errors.append(self._error("POLICY_BLOCKED", str(exc), req))
            except (OSError, UnicodeError) as exc:
                warnings.append(self._warning("UNKNOWN_VALUE", f"cannot parse repository metadata {raw}: {exc}", req))
        return sorted(result)

    def _candidate_source(self, raw: str) -> tuple[bytes, str, str, str]:
        parsed = urlparse(raw)
        if parsed.scheme in {"http", "https"}:
            host = (parsed.hostname or "").lower()
            if parsed.username or parsed.password or host not in set(self.policy.allowed_http_hosts):
                raise _Blocked(f"candidate URL host is not allowlisted: {raw}")
            if self._usage["network_requests"] >= self.policy.max_network_requests:
                raise _LimitExceeded("max_network_requests exceeded")
            self._usage["network_requests"] += 1
            try:
                request = Request(raw, headers={"Accept": "application/json, text/plain, */*"}, method="GET")
                with build_opener(_NoRedirect()).open(request, timeout=self.policy.timeout_seconds) as response:
                    length = response.headers.get("Content-Length")
                    if length and int(length) > self.policy.max_download_bytes:
                        raise _LimitExceeded("candidate response exceeds max_download_bytes")
                    chunks: list[bytes] = []
                    total = 0
                    while True:
                        chunk = response.read(min(64 * 1024, self.policy.max_download_bytes - total + 1))
                        if not chunk:
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                        if total > self.policy.max_download_bytes:
                            raise _LimitExceeded("candidate response exceeds max_download_bytes")
                    data = b"".join(chunks)
                    self._usage["download_bytes"] += len(data)
                    return data, "uri", raw, _sha256(data)
            except HTTPError as exc:
                raise _Unavailable(f"candidate URL returned HTTP {exc.code}: {raw}") from exc
            except URLError as exc:
                raise _Unavailable(f"candidate URL is unavailable: {raw}") from exc
        path = self._local(raw, self._roots())
        data, digest = self._read_local(path)
        return data, "file_path", str(path), digest

    def _parse_candidate_metadata(self, data: bytes, package_name: str | None, source: str) -> list[dict[str, Any]]:
        # Debian repositories commonly publish compressed Packages metadata.
        # Keep the downloaded digest for provenance; only parsing uses the
        # decompressed bytes.
        if data[:2] == b"\x1f\x8b":
            data = gzip.decompress(data)
        elif data[:6] == b"\xfd7zXZ\x00":
            data = lzma.decompress(data)
        text = data.decode("utf-8", "replace")
        value: Any
        try:
            value = json.loads(text)
        except json.JSONDecodeError:
            value = None
        rows: list[dict[str, Any]] = []
        if value is not None:
            raw_rows = value.get("packages", value.get("records", value.get("items", [value]))) if isinstance(value, Mapping) else value
            if isinstance(raw_rows, Mapping):
                raw_rows = [{"name": name, **(item if isinstance(item, Mapping) else {"versions": item})} for name, item in raw_rows.items()]
            if not isinstance(raw_rows, list):
                raise ValueError("candidate JSON must contain a list or package map")
            for raw in raw_rows:
                if not isinstance(raw, Mapping):
                    raise ValueError("candidate JSON records must be objects")
                name = raw.get("name", raw.get("package", raw.get("Package")))
                if package_name and name != package_name:
                    continue
                rows.append({"name": name or package_name, "versions": raw.get("versions", raw.get("available_versions", raw.get("Version", raw.get("version", ())))) , "repository": raw.get("repository", raw.get("repo", source))})
            return rows
        for record in _control_records(text):
            name = record.get("Package")
            if package_name and name != package_name:
                continue
            if name:
                rows.append({"name": name, "versions": [record.get("Version", "")], "repository": record.get("Repository", source)})
        return rows

    def _repository_for_source(self, source: Mapping[str, Any]) -> str | None:
        return source.get("source") if source.get("kind") == "uri" else None

    def _record(self, row: Mapping[str, Any], kind: str, source: Mapping[str, Any], req: PackageAcquisitionRequest) -> dict[str, Any]:
        locator_kind = source["kind"]
        locator_value = source["source"]
        fragment = f"package={row.get('name')}" if row.get("name") else None
        locator = {"kind": locator_kind, "value": locator_value}
        if fragment:
            locator["fragment"] = fragment
        provenance = self._provenance(source, locator, req)
        result = {
            key: value
            for key, value in row.items()
            if value is not None and key not in {"versions"}
        }
        if kind in _MANAGERS:
            result["manager"] = kind
        result.update({"provenance": provenance, "evidence_reference_ids": [self._evidence_id(provenance)], "observed_at": req.observed_at, "content_sha256": source["content_sha256"], "source_kind": kind})
        if req.identity_refs:
            for name, aliases in {
                "candidate_ref": ("candidate_ref", "candidate"),
                "resource_ref": ("resource_ref", "resource"),
                "component_ref": ("component_ref", "component"),
            }.items():
                for alias in aliases:
                    if alias in req.identity_refs:
                        result[name] = req.identity_refs[alias]
                        break
        return result

    def _provenance(self, source: Mapping[str, Any], locator: Mapping[str, Any], req: PackageAcquisitionRequest) -> dict[str, Any]:
        base = req.provenance if isinstance(req.provenance, Mapping) else {}
        source_id = _uuid_or_none(base.get("source_identity_id")) or _uuid({"kind": "source", "source": source["source"]})
        acquisition_id = _uuid_or_none(base.get("acquisition_event_id")) or _uuid({"kind": "acquisition", "source": source["source"], "content": source["content_sha256"]})
        snapshot_id = _uuid_or_none(base.get("snapshot_identity_id")) or _uuid({"kind": "snapshot", "content": source["content_sha256"]})
        content_id = _uuid_or_none(base.get("content_identity_id")) or _uuid({"kind": "content", "sha256": source["content_sha256"]})
        return {"source_identity_id": source_id, "acquisition_event_id": acquisition_id, "snapshot_identity_id": snapshot_id, "content_identity_id": content_id, "locator": dict(locator)}

    def _evidence_id(self, provenance: Mapping[str, Any]) -> str:
        return _uuid({"kind": "evidence", "provenance": provenance})

    def _warning(self, code: str, message: str, req: PackageAcquisitionRequest, details: Mapping[str, Any] | None = None) -> dict[str, Any]:
        if code not in _WARNING_CODES:
            raise ValueError(f"unsupported warning code: {code}")
        result = {"warning_id": _uuid({"warning": code, "message": message, "details": dict(details or {})}), "code": code, "message": message, "occurred_at": req.observed_at}
        return result

    def _warnings(self, messages: Iterable[str], req: PackageAcquisitionRequest, source: Mapping[str, Any]) -> list[dict[str, Any]]:
        return [self._warning("UNKNOWN_VALUE", message, req, {"source": source["source"]}) for message in messages]

    def _error(self, code: str, message: str, req: PackageAcquisitionRequest) -> dict[str, Any]:
        if code not in _ERROR_CODES:
            raise ValueError(f"unsupported error code: {code}")
        return {"error_id": _uuid({"error": code, "message": message}), "code": code, "message": message, "severity": "error", "occurred_at": req.observed_at, "retryable": code in {"SOURCE_UNAVAILABLE", "ACQUISITION_FAILED"}}


def acquire_package_evidence(
    request: PackageAcquisitionRequest | Mapping[str, Any] | None = None,
    *,
    policy: PackageAcquisitionPolicy | Mapping[str, Any] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Convenience entry point for automatic task planners and tests."""

    if request is None:
        request = kwargs
    elif kwargs:
        merged = dict(request) if isinstance(request, Mapping) else {name: getattr(request, name) for name in request.__dataclass_fields__}
        merged.update(kwargs)
        request = merged
    return PackageAcquirer(policy).acquire(request)


__all__ = [
    "PackageAcquisitionError",
    "PackageAcquisitionPolicy",
    "PackageAcquisitionRequest",
    "PackageAcquisition",
    "PackageAcquirer",
    "acquire_package_evidence",
]

PackageAcquisition = PackageAcquirer
