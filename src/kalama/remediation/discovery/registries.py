"""Production adapter for the pinned registries resolver and metadata verification."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, replace
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import threading
import time
from queue import Empty, Queue
from typing import Any, Callable, Mapping, Protocol
from urllib.parse import quote, unquote, urljoin, urlsplit
import xml.etree.ElementTree as ET

from .contracts import (
    DiscoveryRequest, ProviderError, ProviderResult, ProviderStatus, ResourceChecksum,
    ResourceKind, ResourceLocationStatus, ResourceRecord, VerificationDimension,
    VerificationLevel, VerificationResult, VerificationStatus,
)


PROVIDER_IDENTITY = "github.com/git-pkgs/registries v0.14.0"
PROVIDER_NAME = "registries"
SUPPORTED_ECOSYSTEMS = frozenset({"maven", "npm", "pypi", "cargo"})
MAX_RESOLVER_OUTPUT = 256 * 1024
MAX_METADATA_BYTES = 1024 * 1024
DEFAULT_TIMEOUT = 15.0
_DNS_SLOT = threading.BoundedSemaphore(1)

_METADATA_HOSTS = {
    "maven": frozenset({"repo.maven.apache.org", "repo1.maven.org"}),
    "npm": frozenset({"registry.npmjs.org"}),
    "pypi": frozenset({"pypi.org"}),
    "cargo": frozenset({"crates.io", "index.crates.io"}),
}
_ARTIFACT_HOSTS = {
    "maven": frozenset({"repo.maven.apache.org", "repo1.maven.org"}),
    "npm": frozenset({"registry.npmjs.org"}),
    "pypi": frozenset({"files.pythonhosted.org"}),
    "cargo": frozenset({"static.crates.io", "crates.io"}),
}


class ResourceProvider(Protocol):
    def supports(self, request: DiscoveryRequest) -> bool: ...
    def discover(self, request: DiscoveryRequest) -> ProviderResult: ...


@dataclass(frozen=True)
class MetadataResponse:
    status: int
    url: str
    headers: Mapping[str, str]
    body: bytes


MetadataOpener = Callable[[str, float], MetadataResponse]


def _resource_id(request: DiscoveryRequest, url: str) -> str:
    value = f"{request.request_id}\0{url}".encode()
    return f"resource-{hashlib.sha256(value).hexdigest()}"


def _error(request: DiscoveryRequest, status: ProviderStatus, code: str,
           message: str) -> ProviderResult:
    return ProviderResult(request.request_id, PROVIDER_NAME, PROVIDER_IDENTITY, status, (),
                          (ProviderError(code, message),))


def _valid_request(request: DiscoveryRequest) -> bool:
    return bool(request.normalized_purl and request.requested_fixed_version
                and request.package.package_type and request.package.name)


def _validate_url(url: str, hosts: frozenset[str], *, resolve_dns: bool = False) -> bool:
    try:
        parts = urlsplit(url)
        decoded_path = unquote(parts.path)
        if (parts.scheme != "https" or parts.username is not None or parts.password is not None
                or parts.port not in (None, 443) or not parts.hostname
                or parts.hostname.casefold() not in hosts
                or unquote(decoded_path) != decoded_path
                or "\\" in decoded_path or "\x00" in decoded_path
                or ".." in decoded_path.split("/")):
            return False
        if resolve_dns:
            _public_addresses(parts.hostname)
        return True
    except (OSError, TypeError, ValueError):
        return False


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("metadata request timed out")
    return remaining


def _before_deadline(connection: http.client.HTTPSConnection, deadline: float,
                     operation: Callable[[], Any]) -> Any:
    """Abort blocking I/O at the deadline; socket timeouts alone are per-operation."""
    expired = threading.Event()

    def abort() -> None:
        expired.set()
        if connection.sock is not None:
            try:
                connection.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        connection.close()

    timer = threading.Timer(_remaining(deadline), abort)
    timer.daemon = True
    timer.start()
    try:
        value = operation()
    except OSError as exc:
        if expired.is_set():
            raise TimeoutError("metadata request timed out") from exc
        raise
    finally:
        timer.cancel()
    if expired.is_set():
        raise TimeoutError("metadata request timed out")
    _remaining(deadline)
    return value


def _public_addresses(host: str, deadline: float | None = None) -> tuple[str, ...]:
    if deadline is None:
        records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    else:
        result: Queue = Queue(maxsize=1)
        if not _DNS_SLOT.acquire(timeout=_remaining(deadline)):
            raise TimeoutError("metadata DNS resolution timed out")

        def resolve() -> None:
            try:
                result.put((socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM), None))
            except OSError as exc:
                result.put((None, exc))
            finally:
                _DNS_SLOT.release()

        threading.Thread(target=resolve, daemon=True).start()
        try:
            records, error = result.get(timeout=_remaining(deadline))
        except Empty as exc:
            raise TimeoutError("metadata DNS resolution timed out") from exc
        if error is not None:
            raise error
    addresses = tuple(dict.fromkeys(item[4][0] for item in records))
    if not addresses or any(not ipaddress.ip_address(item).is_global for item in addresses):
        raise ValueError("metadata host did not resolve exclusively to public addresses")
    return addresses


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to already-validated addresses while retaining TLS hostname checks."""

    def __init__(self, host: str, addresses: tuple[str, ...], deadline: float):
        super().__init__(host, 443, timeout=_remaining(deadline),
                         context=ssl.create_default_context())
        self._addresses = addresses
        self._deadline = deadline

    def connect(self) -> None:
        last_error = None
        for address in self._addresses:
            try:
                self.sock = socket.create_connection((address, 443),
                                                     _remaining(self._deadline))
                self.sock.settimeout(_remaining(self._deadline))
                self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)
                self.sock.settimeout(_remaining(self._deadline))
                return
            except OSError as exc:
                last_error = exc
        raise last_error or OSError("metadata connection failed")


def _kind(ecosystem: str, filename: str, evidence: Any) -> ResourceKind:
    if (ecosystem == "cargo"
            or (ecosystem == "maven" and evidence == "REGISTRY_METADATA"
                and filename.endswith("-sources.jar"))):
        return ResourceKind.PACKAGE_SOURCE_ARCHIVE
    return ResourceKind.BINARY_PACKAGE


def _package_name(request: DiscoveryRequest) -> str:
    if not request.package.namespace:
        return request.package.name or ""
    namespace = request.package.namespace
    if request.package.package_type == "maven":
        return f"{namespace}:{request.package.name}"
    if request.package.package_type == "npm" and not namespace.startswith("@"):
        namespace = "@" + namespace
    return f"{namespace}/{request.package.name}"


class RegistriesProvider:
    def __init__(self, runner, resolver_path: str | None, *, timeout: float = DEFAULT_TIMEOUT):
        self.runner = runner
        self.resolver_path = resolver_path
        self.timeout = timeout

    def supports(self, request: DiscoveryRequest) -> bool:
        return request.package.package_type in SUPPORTED_ECOSYSTEMS

    def discover(self, request: DiscoveryRequest) -> ProviderResult:
        started = time.monotonic()
        if not _valid_request(request):
            return _error(request, ProviderStatus.INVALID_REQUEST, "INVALID_REQUEST",
                          "a normalized PURL with an exact requested version is required")
        if not self.supports(request):
            return ProviderResult(request.request_id, PROVIDER_NAME, PROVIDER_IDENTITY,
                                  ProviderStatus.UNSUPPORTED)
        if request.package.qualifiers or request.package.subpath:
            return _error(request, ProviderStatus.INVALID_REQUEST, "INVALID_REQUEST",
                          "PURL qualifiers and subpaths are not supported by this provider")
        if not self.resolver_path or not os.path.isabs(self.resolver_path):
            return _error(request, ProviderStatus.UNAVAILABLE, "PROVIDER_UNAVAILABLE",
                          "registry resolver is not configured with an absolute path")
        path = Path(self.resolver_path)
        if not path.is_file() or not os.access(path, os.X_OK):
            return _error(request, ProviderStatus.UNAVAILABLE, "PROVIDER_UNAVAILABLE",
                          "registry resolver is unavailable")

        try:
            handshake = self.runner.run((self.resolver_path, "--version"), timeout=self.timeout)
        except OSError:
            return _error(request, ProviderStatus.UNAVAILABLE, "PROVIDER_UNAVAILABLE",
                          "registry resolver could not be executed")
        if handshake.exit_code != 0:
            return _error(request, ProviderStatus.UNAVAILABLE, "PROVIDER_UNAVAILABLE",
                          "registry resolver version could not be read")
        if handshake.stdout.strip() != PROVIDER_IDENTITY:
            return _error(request, ProviderStatus.PROVIDER_ERROR, "PROVIDER_VERSION_MISMATCH",
                          "registry resolver version is incompatible")

        try:
            result = self.runner.run((self.resolver_path, request.normalized_purl),
                                     timeout=self.timeout)
        except OSError:
            return _error(request, ProviderStatus.UNAVAILABLE, "PROVIDER_UNAVAILABLE",
                          "registry resolver could not be executed")
        if result.exit_code == 124:
            return _error(request, ProviderStatus.UNAVAILABLE, "PROVIDER_TIMEOUT",
                          "registry resolver timed out")
        if result.exit_code == 127:
            return _error(request, ProviderStatus.UNAVAILABLE, "PROVIDER_UNAVAILABLE",
                          "registry resolver is unavailable")
        raw = getattr(result, "stdout_bytes", None)
        if raw is None:
            raw = result.stdout.encode("utf-8")
        if len(raw) > MAX_RESOLVER_OUTPUT:
            return _error(request, ProviderStatus.PROVIDER_ERROR, "PROVIDER_PROTOCOL_ERROR",
                          "registry resolver output exceeded the size limit")
        try:
            text = raw.decode("utf-8", errors="strict")
            decoder = json.JSONDecoder()
            payload, end = decoder.raw_decode(text)
            if text[end:].strip() or not isinstance(payload, dict):
                raise ValueError
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return _error(request, ProviderStatus.PROVIDER_ERROR, "PROVIDER_PROTOCOL_ERROR",
                          "registry resolver returned invalid JSON")
        return self._parse(request, result.exit_code, payload, time.monotonic() - started)

    def _parse(self, request: DiscoveryRequest, exit_code: int, payload: Mapping[str, Any],
               elapsed: float) -> ProviderResult:
        status = payload.get("status")
        if payload.get("provider") != PROVIDER_IDENTITY:
            return _error(request, ProviderStatus.PROVIDER_ERROR, "PROVIDER_VERSION_MISMATCH",
                          "registry resolver response has an incompatible provider identity")
        request_identity = (request.package.package_type, request.normalized_purl,
                            request.requested_fixed_version)
        reported_identity = (payload.get("ecosystem"), payload.get("purl"),
                             payload.get("requested_version"))
        if (status in {"FOUND", "NOT_FOUND"}
                and (reported_identity != request_identity
                     or payload.get("package") != _package_name(request))):
            return _error(request, ProviderStatus.PROVIDER_ERROR, "PROVIDER_RESPONSE_MISMATCH",
                          "registry resolver response does not match the request")
        if status == "NOT_FOUND":
            return ProviderResult(request.request_id, PROVIDER_NAME, PROVIDER_IDENTITY,
                                  ProviderStatus.NOT_FOUND, elapsed_seconds=elapsed)
        if status == "UNSUPPORTED":
            return ProviderResult(request.request_id, PROVIDER_NAME, PROVIDER_IDENTITY,
                                  ProviderStatus.UNSUPPORTED, elapsed_seconds=elapsed)
        if status != "FOUND" or exit_code != 0:
            errors = payload.get("errors")
            timeout = isinstance(errors, list) and any(
                isinstance(item, dict) and item.get("kind") == "TIMEOUT" for item in errors)
            return _error(request, ProviderStatus.UNAVAILABLE if timeout else ProviderStatus.PROVIDER_ERROR,
                          "PROVIDER_TIMEOUT" if timeout else "PROVIDER_PROTOCOL_ERROR",
                          "registry resolver failed")
        if (payload.get("resolved_version") != request.requested_fixed_version
                or payload.get("package") != _package_name(request)):
            return _error(request, ProviderStatus.PROVIDER_ERROR, "PROVIDER_RESPONSE_MISMATCH",
                          "registry resolver response does not match the request")
        artifacts = payload.get("artifacts")
        if not isinstance(artifacts, list):
            return _error(request, ProviderStatus.PROVIDER_ERROR, "PROVIDER_PROTOCOL_ERROR",
                          "registry resolver artifacts must be an array")
        resources = []
        hosts = _ARTIFACT_HOSTS[request.package.package_type]
        limited = len(artifacts) > 32
        for item in artifacts[:32]:
            if not isinstance(item, dict):
                return _error(request, ProviderStatus.PROVIDER_ERROR, "PROVIDER_PROTOCOL_ERROR",
                              "registry resolver returned an invalid artifact")
            url, filename = item.get("url"), item.get("filename")
            if not isinstance(url, str) or not isinstance(filename, str):
                continue
            if not _validate_url(url, hosts):
                continue
            resources.append(ResourceRecord(
                _resource_id(request, url), request.package, request.requested_fixed_version,
                request.requested_fixed_version, request.repository_context.architecture,
                request.repository_context.distro, PROVIDER_NAME, PROVIDER_IDENTITY,
                _kind(request.package.package_type, filename, item.get("evidence")), url,
                ResourceLocationStatus.CANDIDATE_ONLY, filename,
                item.get("size") if isinstance(item.get("size"), int) else None,
            ))
        provider_status = (ProviderStatus.RESOLVED if resources and not limited
                           else ProviderStatus.PARTIAL)
        errors = ((ProviderError("PROVIDER_RESULT_LIMIT",
                                 "registry resolver returned too many artifacts"),)
                  if limited else ())
        return ProviderResult(request.request_id, PROVIDER_NAME, PROVIDER_IDENTITY,
                              provider_status, tuple(resources), errors=errors,
                              elapsed_seconds=elapsed)


class RegistryMetadataVerifier:
    def __init__(self, opener: MetadataOpener | None = None, *,
                 artifact_opener: MetadataOpener | None = None,
                 timeout: float = DEFAULT_TIMEOUT):
        self.opener = opener or self._open
        self.artifact_opener = artifact_opener or (self._head if opener is None else None)
        self.timeout = timeout

    def _open(self, url: str, timeout: float) -> MetadataResponse:
        return self._request(url, timeout, "GET")

    def _head(self, url: str, timeout: float) -> MetadataResponse:
        return self._request(url, timeout, "HEAD")

    def _request(self, url: str, timeout: float, method: str) -> MetadataResponse:
        current = url
        deadline = time.monotonic() + timeout
        for _ in range(4):
            ecosystem = self._ecosystem_for_metadata_url(current)
            if not ecosystem or not _validate_url(current, _METADATA_HOSTS[ecosystem]):
                raise ValueError("metadata URL failed trust-boundary validation")
            parts = urlsplit(current)
            connection = _PinnedHTTPSConnection(
                parts.hostname or "", _public_addresses(parts.hostname or "", deadline), deadline)
            try:
                path = parts.path or "/"
                if parts.query:
                    path += "?" + parts.query
                connection.request(method, path, headers={
                    "Accept-Encoding": "identity", "User-Agent": "kalama-registry-verifier/1",
                })
                response = _before_deadline(connection, deadline, connection.getresponse)
                headers = {key: value for key, value in response.getheaders()}
                if response.status in (301, 302, 303, 307, 308) and headers.get("Location"):
                    _before_deadline(connection, deadline,
                                     lambda: response.read(MAX_METADATA_BYTES + 1))
                    current = urljoin(current, headers["Location"])
                    continue
                body = _before_deadline(connection, deadline,
                                        lambda: response.read(MAX_METADATA_BYTES + 1))
                status = response.status
            finally:
                connection.close()
            encoding = headers.get("Content-Encoding", "identity").casefold()
            if encoding not in ("", "identity"):
                raise ValueError("compressed metadata responses are not accepted")
            if len(body) > MAX_METADATA_BYTES:
                raise ValueError("metadata response exceeded the size limit")
            return MetadataResponse(status, current, headers, body)
        raise ValueError("metadata redirect limit exceeded")

    @staticmethod
    def _ecosystem_for_metadata_url(url: str) -> str | None:
        host = (urlsplit(url).hostname or "").casefold()
        return next((name for name, hosts in _METADATA_HOSTS.items() if host in hosts), None)

    def metadata_url(self, request: DiscoveryRequest) -> str:
        ecosystem = request.package.package_type
        name = request.package.name or ""
        namespace = request.package.namespace or ""
        version = request.requested_fixed_version or ""
        if ecosystem == "maven":
            group = namespace.replace(".", "/")
            return (f"https://repo.maven.apache.org/maven2/{quote(group, safe='/')}/"
                    f"{quote(name, safe='')}/{quote(version, safe='')}/{quote(name, safe='')}-"
                    f"{quote(version, safe='')}.pom")
        if ecosystem == "npm":
            full = f"@{namespace}/{name}" if namespace else name
            return f"https://registry.npmjs.org/{quote(full, safe='')}/{quote(version, safe='')}"
        if ecosystem == "pypi":
            return f"https://pypi.org/pypi/{quote(name, safe='')}/{quote(version, safe='')}/json"
        if ecosystem == "cargo":
            return f"https://crates.io/api/v1/crates/{quote(name, safe='')}/{quote(version, safe='')}"
        raise ValueError("unsupported ecosystem")

    def version_absence_evidence(self, request: DiscoveryRequest) -> Mapping[str, Any] | None:
        source = self.metadata_url(request)
        try:
            response = self.opener(source, self.timeout)
            if response.status == 404:
                return {"kind": "AUTHORITATIVE_VERSION_ABSENCE", "source": source,
                        "http_status": 404, "status": "VERIFIED"}
        except (http.client.HTTPException, OSError, ValueError, TimeoutError):
            pass
        return None

    def verify(self, request: DiscoveryRequest, resource: ResourceRecord
               ) -> tuple[ResourceRecord, VerificationResult]:
        source = self.metadata_url(request)
        unverified = VerificationDimension(VerificationStatus.UNVERIFIED, source=source)
        not_applicable = VerificationDimension(VerificationStatus.NOT_APPLICABLE, source=source)
        try:
            if not _validate_url(source, _METADATA_HOSTS[request.package.package_type]):
                raise ValueError("unsafe metadata URL")
            response = self.opener(source, self.timeout)
            if len(response.body) > MAX_METADATA_BYTES:
                raise ValueError("metadata response exceeded the size limit")
            if response.status != 200:
                raise ValueError("authoritative metadata was unavailable")
            identity_ok, version_ok, binding_ok, checksums, verified_kind = self._inspect(
                request, resource, response.body)
            if request.package.package_type == "maven" and binding_ok:
                binding_ok = self._maven_artifact_exists(request, resource)
                if binding_ok:
                    checksums = self._maven_checksums(resource)
        except (ET.ParseError, UnicodeDecodeError, json.JSONDecodeError, OSError,
                http.client.HTTPException, TimeoutError, TypeError, ValueError):
            verification = VerificationResult(
                request.request_id, resource.resource_id, unverified, unverified,
                not_applicable, unverified, unverified, unverified, unverified, (),
                ("authoritative registry metadata",))
            return resource, verification
        identity = VerificationDimension(
            VerificationStatus.VERIFIED if identity_ok else VerificationStatus.MISMATCH,
            "authoritative metadata package identity", source,
            None if identity_ok else "PROVIDER_RESPONSE_MISMATCH")
        version = VerificationDimension(
            VerificationStatus.VERIFIED if version_ok else VerificationStatus.MISMATCH,
            "authoritative metadata exact version", source,
            None if version_ok else "PROVIDER_RESPONSE_MISMATCH")
        distribution = VerificationDimension(
            VerificationStatus.VERIFIED if binding_ok else VerificationStatus.MISMATCH,
            "candidate URL binding", source,
            None if binding_ok else "RESOURCE_URL_MISMATCH")
        verified = identity_ok and version_ok and binding_ok
        updated = replace(
            resource,
            location_status=(ResourceLocationStatus.EVIDENCE_BACKED if verified
                             else ResourceLocationStatus.CANDIDATE_ONLY),
            kind=verified_kind if verified else resource.kind,
            checksums=checksums if verified else (),
        )
        verification = VerificationResult(
            request.request_id, resource.resource_id, identity, version, not_applicable,
            distribution, unverified, unverified, not_applicable,
            (VerificationLevel.METADATA_VERIFIED,) if verified else (),
            () if verified else ("matching identity, version, and artifact URL",),
        )
        return updated, verification

    def _maven_artifact_exists(self, request: DiscoveryRequest,
                               resource: ResourceRecord) -> bool:
        if self.artifact_opener is None:
            return False
        if not _validate_url(resource.url, _ARTIFACT_HOSTS["maven"]):
            return False
        response = self.artifact_opener(resource.url, self.timeout)
        return response.status in (200, 204)

    def _inspect(self, request: DiscoveryRequest, resource: ResourceRecord, body: bytes
                 ) -> tuple[bool, bool, bool, tuple[ResourceChecksum, ...], ResourceKind | None]:
        ecosystem = request.package.package_type
        if ecosystem == "maven":
            if b"<!DOCTYPE" in body.upper() or b"<!ENTITY" in body.upper():
                raise ValueError("unsafe XML")
            root = ET.fromstring(body)
            def text(name: str) -> str | None:
                node = root.find(f"{{*}}{name}")
                return node.text.strip() if node is not None and node.text else None
            parent = root.find("{*}parent")
            def inherited(name: str) -> str | None:
                value = text(name)
                if value or parent is None:
                    return value
                node = parent.find(f"{{*}}{name}")
                return node.text.strip() if node is not None and node.text else None
            group, artifact, version = inherited("groupId"), text("artifactId"), inherited("version")
            packaging = text("packaging") or "jar"
            expected = self._maven_artifact_urls(request, resource.filename or "")
            expected_filename = f"{request.package.name}-{request.requested_fixed_version}.jar"
            return (group == request.package.namespace and artifact == request.package.name,
                    version == request.requested_fixed_version,
                    packaging == "jar" and resource.filename == expected_filename
                    and resource.url in expected, (), ResourceKind.BINARY_PACKAGE)
        payload = json.loads(body.decode("utf-8", errors="strict"))
        if not isinstance(payload, dict):
            raise ValueError("metadata must be an object")
        if ecosystem == "npm":
            dist = payload.get("dist") if isinstance(payload.get("dist"), dict) else {}
            full = (f"@{request.package.namespace}/{request.package.name}"
                    if request.package.namespace else request.package.name)
            checksums = self._integrity(
                dist.get("integrity"), "npm exact-version metadata dist.integrity")
            shasum = self._hex_checksum(
                "sha1", dist.get("shasum"), "npm exact-version metadata dist.shasum")
            return (payload.get("name") == full,
                    payload.get("version") == request.requested_fixed_version,
                    dist.get("tarball") == resource.url, checksums + shasum,
                    ResourceKind.BINARY_PACKAGE)
        if ecosystem == "pypi":
            info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
            urls = payload.get("urls") if isinstance(payload.get("urls"), list) else []
            match = next((item for item in urls if isinstance(item, dict)
                          and item.get("url") == resource.url
                          and item.get("filename") == resource.filename), None)
            verified_kind = ({"bdist_wheel": ResourceKind.BINARY_PACKAGE,
                              "sdist": ResourceKind.PACKAGE_SOURCE_ARCHIVE}.get(
                                  match.get("packagetype")) if match else None)
            checksums = self._digests(match.get("digests") if match else None,
                                      "PyPI exact-release metadata")
            normalize = lambda value: re.sub(r"[-_.]+", "-", str(value)).lower()
            return (normalize(info.get("name")) == normalize(request.package.name),
                    info.get("version") == request.requested_fixed_version,
                    bool(match) and verified_kind is not None, checksums, verified_kind)
        version = payload.get("version") if isinstance(payload.get("version"), dict) else {}
        crate = payload.get("crate") if isinstance(payload.get("crate"), dict) else {}
        expected = (f"https://static.crates.io/crates/{request.package.name}/"
                    f"{request.package.name}-{request.requested_fixed_version}.crate")
        checksum = version.get("checksum")
        checksums = self._hex_checksum(
            "sha256", checksum, "crates.io exact-version metadata")
        return ((version.get("crate") == request.package.name
                 or crate.get("name") == request.package.name),
                version.get("num") == request.requested_fixed_version,
                resource.url == expected, checksums, ResourceKind.PACKAGE_SOURCE_ARCHIVE)

    @staticmethod
    def _integrity(value: Any, provenance: str) -> tuple[ResourceChecksum, ...]:
        checksums = []
        digest_lengths = {"sha256": 32, "sha384": 48, "sha512": 64}
        for item in value.split() if isinstance(value, str) else ():
            if "-" not in item:
                continue
            algorithm, checksum = item.split("-", 1)
            algorithm = algorithm.lower()
            if algorithm not in digest_lengths or not checksum:
                continue
            try:
                digest = base64.b64decode(checksum, validate=True)
            except (binascii.Error, ValueError):
                continue
            if len(digest) != digest_lengths[algorithm]:
                continue
            checksums.append(ResourceChecksum(algorithm, checksum, provenance))
        return tuple(checksums)

    @staticmethod
    def _hex_checksum(algorithm: str, value: Any,
                      provenance: str) -> tuple[ResourceChecksum, ...]:
        lengths = {"md5": 32, "sha1": 40, "sha256": 64, "sha384": 96,
                   "sha512": 128, "blake2b_256": 64}
        expected = lengths.get(algorithm.lower())
        if (expected is None or not isinstance(value, str)
                or not re.fullmatch(rf"[0-9a-fA-F]{{{expected}}}", value)):
            return ()
        return (ResourceChecksum(algorithm.lower(), value.lower(), provenance),)

    @staticmethod
    def _digests(value: Any, provenance: str) -> tuple[ResourceChecksum, ...]:
        if not isinstance(value, dict):
            return ()
        return tuple(checksum for key, item in sorted(value.items())
                     for checksum in RegistryMetadataVerifier._hex_checksum(
                         str(key), item, provenance))

    def _maven_checksums(self, resource: ResourceRecord) -> tuple[ResourceChecksum, ...]:
        for algorithm, suffix in (("sha256", ".sha256"), ("sha1", ".sha1")):
            sidecar = (resource.url or "") + suffix
            if not _validate_url(sidecar, _ARTIFACT_HOSTS["maven"]):
                return ()
            try:
                response = self.opener(sidecar, self.timeout)
            except (http.client.HTTPException, OSError, TimeoutError, ValueError):
                return ()
            if response.status == 404:
                continue
            if response.status != 200 or response.url != sidecar:
                return ()
            try:
                value = response.body.decode("ascii", errors="strict").strip().split()[0]
            except (UnicodeDecodeError, IndexError):
                return ()
            return self._hex_checksum(algorithm, value, sidecar)
        return ()

    @staticmethod
    def _maven_artifact_urls(request: DiscoveryRequest, filename: str) -> set[str]:
        group = (request.package.namespace or "").replace(".", "/")
        path = f"{group}/{request.package.name}/{request.requested_fixed_version}/{filename}"
        return {f"https://{host}/maven2/{path}"
                for host in ("repo.maven.apache.org", "repo1.maven.org")}
