"""Bounded, read-only Docker Engine image acquisition.

This module is deliberately below the provider boundary.  It talks only to
the Docker Engine HTTP API, never to a container shell, and returns
contract-shaped observations plus the lineage records needed by a later
service integration.  It does not register or merge identities.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import socket
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Protocol, Sequence
from urllib.parse import quote, unquote, urlsplit
from uuid import UUID

from standalone_evidence_collector.providers.models import ResourceLimits
from standalone_evidence_collector.serialization.canonical import canonical_bytes, canonical_json
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key, validate_uuid_v4


DEFAULT_DOCKER_SOCKET = "/var/run/docker.sock"
DEFAULT_API_VERSION = "v1.41"
DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_HISTORY_ENTRIES = 256
DEFAULT_MAX_LAYERS = 512
DEFAULT_MAX_OBSERVATIONS = 64
DEFAULT_TIMEOUT_SECONDS = 2.0
LOCAL_DOCKER_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

TRIVY_ARTIFACT_ID = "trivy_artifact_id"
LOCAL_IMAGE_ID = "local_image_id"
REGISTRY_MANIFEST_DIGEST = "registry_manifest_digest"
REGISTRY_INDEX_DIGEST = "registry_index_digest"


class DockerAcquisitionError(RuntimeError):
    """A bounded Docker acquisition operation failed."""

    def __init__(self, code: str, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = dict(details or {})


class DockerEndpointError(DockerAcquisitionError):
    def __init__(self, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__("POLICY_BLOCKED", message, details=details)


class DockerTransportError(DockerAcquisitionError):
    pass


class DockerResponseLimitError(DockerAcquisitionError):
    def __init__(self, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__("POLICY_BLOCKED", message, details=details)


class DockerTransport(Protocol):
    """The minimal GET-only transport used by :class:`DockerAcquisition`."""

    def request(
        self,
        method: str,
        path: str,
        *,
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> bytes | Mapping[str, Any]:
        ...


def _deterministic_uuid(kind: str, value: Any) -> str:
    raw = bytearray(hashlib.sha256(canonical_bytes({"kind": kind, "value": value})).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(raw)))


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _non_empty(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DockerAcquisitionError("INVALID_REQUEST", f"{field} must be a non-empty string", details={"field": field})
    return value.strip()


def _sha256_digest(raw: bytes) -> dict[str, str]:
    return {"algorithm": "sha256", "encoding": "hex", "value": hashlib.sha256(raw).hexdigest()}


def _digest(value: Any, field: str = "digest") -> str:
    value = value.get("value") if isinstance(value, Mapping) and value.get("value_type") == "digest" else value
    if not isinstance(value, str):
        raise DockerAcquisitionError("SCHEMA_FAILED", f"{field} must be a sha256 digest", details={"field": field})
    value = value.lower()
    if value.startswith("sha256:"):
        value = value[7:]
    if len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
        raise DockerAcquisitionError("SCHEMA_FAILED", f"{field} must be a sha256 digest", details={"field": field})
    return f"sha256:{value}"


def _typed_string(value: str) -> dict[str, str]:
    return {"value_type": "string", "value": value}


def _typed_digest(value: str) -> dict[str, Any]:
    return {"value_type": "digest", "value": {"algorithm": "sha256", "encoding": "hex", "value": _digest(value).split(":", 1)[1]}}


def _locator(value: str, *, kind: str = "json_pointer") -> dict[str, str]:
    return {"kind": kind, "value": _non_empty(value, "locator.value")}


def _safe_json(value: bytes | Mapping[str, Any] | list[Any], *, max_bytes: int, path: str) -> tuple[Any, bytes]:
    if isinstance(value, Mapping):
        raw = canonical_bytes(value)
        decoded: Any = value
    elif isinstance(value, list):
        raw = canonical_bytes(value)
        decoded = value
    elif isinstance(value, bytes):
        if len(value) > max_bytes:
            raise DockerResponseLimitError(
                "Docker response exceeds max_snapshot_bytes",
                details={"path": path, "bytes": len(value), "limit": max_bytes},
            )
        raw = value
        try:
            decoded = json.loads(value.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DockerAcquisitionError("PARSE_FAILED", "Docker response is not valid UTF-8 JSON", details={"path": path}) from exc
    else:
        raise DockerAcquisitionError("PARSE_FAILED", "Docker transport returned an unsupported response type", details={"path": path})
    if len(raw) > max_bytes:
        raise DockerResponseLimitError(
            "Docker response exceeds max_snapshot_bytes",
            details={"path": path, "bytes": len(raw), "limit": max_bytes},
        )
    if not isinstance(decoded, (Mapping, list)):
        raise DockerAcquisitionError("SCHEMA_FAILED", "Docker response must be a JSON object or array", details={"path": path})
    return decoded, raw


@dataclass(frozen=True, slots=True)
class DockerEndpoint:
    """Validated Docker endpoint; only explicit or local allowlisted endpoints are accepted."""

    scheme: str
    address: str
    base_path: str = ""

    @classmethod
    def resolve(
        cls,
        endpoint: str | None = None,
        *,
        allowed_endpoints: Sequence[str] = (),
        allowed_hosts: Sequence[str] = tuple(sorted(LOCAL_DOCKER_HOSTS)),
        allowed_unix_sockets: Sequence[str] = (DEFAULT_DOCKER_SOCKET,),
    ) -> "DockerEndpoint":
        raw = endpoint or f"unix://{DEFAULT_DOCKER_SOCKET}"
        if not isinstance(raw, str) or not raw:
            raise DockerEndpointError("Docker endpoint must be a non-empty string")
        explicit = set(allowed_endpoints)
        if raw.startswith("/"):
            raw = f"unix://{raw}"
        parsed = urlsplit(raw)
        if parsed.scheme == "unix":
            path = unquote(parsed.path)
            if not path or path not in set(allowed_unix_sockets) and raw not in explicit:
                raise DockerEndpointError("Docker Unix socket is not allowlisted", details={"socket": path})
            if parsed.netloc and parsed.netloc not in {"", "localhost"}:
                raise DockerEndpointError("Docker Unix endpoint has an invalid authority")
            return cls("unix", path)
        if parsed.scheme not in {"http", "https"}:
            raise DockerEndpointError("Docker endpoint scheme is not allowlisted", details={"scheme": parsed.scheme})
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise DockerEndpointError("Docker endpoint must not contain credentials, query, or fragment")
        host = (parsed.hostname or "").lower()
        if not host:
            raise DockerEndpointError("Docker endpoint host is required")
        host_allowlisted = host in {item.lower() for item in allowed_hosts}
        exact_allowlisted = raw in explicit
        if not host_allowlisted and not exact_allowlisted:
            raise DockerEndpointError("Docker endpoint host is not allowlisted", details={"host": host})
        if parsed.scheme == "http" and not host_allowlisted and not exact_allowlisted:
            raise DockerEndpointError("insecure Docker endpoint requires an explicit allowlist entry")
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise DockerEndpointError("Docker endpoint port is invalid")
        base = parsed.path.rstrip("/")
        return cls(parsed.scheme, host if parsed.port is None else f"{host}:{parsed.port}", base)

    def display(self) -> str:
        if self.scheme == "unix":
            return f"unix://{self.address}"
        return f"{self.scheme}://{self.address}{self.base_path}"

    def api_path(self, path: str) -> str:
        if not isinstance(path, str) or not path.startswith("/") or ".." in path.split("/"):
            raise DockerEndpointError("Docker API path is invalid")
        prefix = self.base_path
        if prefix and path.startswith(prefix + "/"):
            return path
        return f"{prefix}{path}" if prefix else path


class UnixSocketDockerTransport:
    """Small HTTP/1.1 GET client over a Unix domain socket."""

    def __init__(self, socket_path: str = DEFAULT_DOCKER_SOCKET, *, api_version: str = DEFAULT_API_VERSION, socket_factory: Callable[..., Any] = socket.socket) -> None:
        self.socket_path = _non_empty(socket_path, "socket_path")
        self.api_version = _non_empty(api_version, "api_version").strip("/")
        self._socket_factory = socket_factory

    def request(self, method: str, path: str, *, timeout_seconds: float, max_response_bytes: int) -> bytes:
        if method.upper() != "GET":
            raise DockerTransportError("POLICY_BLOCKED", "Docker transport only permits GET")
        if max_response_bytes < 1:
            raise DockerResponseLimitError("max_response_bytes must be positive")
        request_path = f"/{self.api_version}{path}"
        client = None
        try:
            client = self._socket_factory(socket.AF_UNIX, socket.SOCK_STREAM)
            client.settimeout(timeout_seconds)
            client.connect(self.socket_path)
            client.sendall(
                (
                    f"GET {request_path} HTTP/1.1\r\n"
                    "Host: docker-engine\r\n"
                    "Accept: application/json\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
            )
            return _read_http_response(client, max_response_bytes=max_response_bytes)
        except DockerAcquisitionError:
            raise
        except PermissionError as exc:
            raise DockerTransportError("SOURCE_UNAVAILABLE", "Docker Unix socket permission denied", details={"socket": self.socket_path}) from exc
        except (FileNotFoundError, ConnectionError, OSError, socket.timeout) as exc:
            raise DockerTransportError("SOURCE_UNAVAILABLE", "Docker Unix socket is unavailable", details={"socket": self.socket_path, "error": type(exc).__name__}) from exc
        finally:
            if client is not None:
                try:
                    client.close()
                except OSError:
                    pass


class HttpDockerTransport:
    """GET-only Docker Engine transport for a validated HTTP(S) endpoint."""

    def __init__(self, endpoint: DockerEndpoint, *, api_version: str = DEFAULT_API_VERSION) -> None:
        if endpoint.scheme not in {"http", "https"}:
            raise ValueError("HttpDockerTransport requires an http or https endpoint")
        self.endpoint = endpoint
        self.api_version = _non_empty(api_version, "api_version").strip("/")

    def request(self, method: str, path: str, *, timeout_seconds: float, max_response_bytes: int) -> bytes:
        if method.upper() != "GET":
            raise DockerTransportError("POLICY_BLOCKED", "Docker transport only permits GET")
        request_path = f"/{self.api_version}{self.endpoint.api_path(path)}"
        connection_cls = http.client.HTTPSConnection if self.endpoint.scheme == "https" else http.client.HTTPConnection
        connection = connection_cls(self.endpoint.address, timeout=timeout_seconds)
        try:
            connection.request("GET", request_path, headers={"Accept": "application/json", "Connection": "close"})
            response = connection.getresponse()
            length = response.getheader("Content-Length")
            if length is not None:
                try:
                    if int(length) > max_response_bytes:
                        raise DockerResponseLimitError("Docker response exceeds max_response_bytes", details={"path": path, "limit": max_response_bytes})
                except ValueError as exc:
                    raise DockerAcquisitionError("PARSE_FAILED", "Docker Content-Length is malformed", details={"path": path}) from exc
            body = response.read(max_response_bytes + 1)
            if len(body) > max_response_bytes:
                raise DockerResponseLimitError("Docker response exceeds max_response_bytes", details={"path": path, "limit": max_response_bytes})
            if response.status < 200 or response.status >= 300:
                raise DockerTransportError("SOURCE_UNAVAILABLE", "Docker Engine returned an HTTP error", details={"path": path, "status": response.status})
            return body
        except DockerAcquisitionError:
            raise
        except (OSError, http.client.HTTPException, socket.timeout) as exc:
            raise DockerTransportError("SOURCE_UNAVAILABLE", "Docker HTTP endpoint is unavailable", details={"endpoint": self.endpoint.display(), "error": type(exc).__name__}) from exc
        finally:
            connection.close()


def _read_http_response(client: Any, *, max_response_bytes: int) -> bytes:
    header = bytearray()
    while b"\r\n\r\n" not in header:
        chunk = client.recv(min(8192, max_response_bytes + 1 - len(header)))
        if not chunk:
            raise DockerTransportError("SOURCE_UNAVAILABLE", "Docker response ended before headers")
        header.extend(chunk)
        if len(header) > 65536:
            raise DockerResponseLimitError("Docker response headers exceed the fixed limit")
    header_bytes, body = bytes(header).split(b"\r\n\r\n", 1)
    lines = header_bytes.decode("iso-8859-1").split("\r\n")
    try:
        status = int(lines[0].split(" ", 2)[1])
    except (IndexError, ValueError) as exc:
        raise DockerAcquisitionError("PARSE_FAILED", "Docker HTTP status line is malformed") from exc
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.casefold()] = value.strip()
    if status < 200 or status >= 300:
        raise DockerTransportError("SOURCE_UNAVAILABLE", "Docker Engine returned an HTTP error", details={"status": status})
    length = headers.get("content-length")
    if length is not None:
        try:
            expected = int(length)
        except ValueError as exc:
            raise DockerAcquisitionError("PARSE_FAILED", "Docker Content-Length is malformed") from exc
        if expected > max_response_bytes:
            raise DockerResponseLimitError("Docker response exceeds max_response_bytes", details={"limit": max_response_bytes})
        while len(body) < expected:
            body += client.recv(min(8192, expected - len(body)))
            if not body or len(body) == 0:
                raise DockerTransportError("SOURCE_UNAVAILABLE", "Docker response ended before Content-Length")
        return body[:expected]
    while len(body) <= max_response_bytes:
        chunk = client.recv(min(8192, max_response_bytes + 1 - len(body)))
        if not chunk:
            return body
        body += chunk
    raise DockerResponseLimitError("Docker response exceeds max_response_bytes", details={"limit": max_response_bytes})


@dataclass(frozen=True, slots=True)
class DockerAcquisitionPolicy:
    """Conservative limits and metadata disclosure controls for one acquisition."""

    max_snapshot_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    max_history_entries: int = DEFAULT_MAX_HISTORY_ENTRIES
    max_layers: int = DEFAULT_MAX_LAYERS
    max_observations: int = DEFAULT_MAX_OBSERVATIONS
    max_network_requests: int = 2
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    include_history: bool = True
    include_config_metadata: bool = True
    include_labels: bool = False
    include_env_keys: bool = True
    include_command_metadata: bool = False

    def __post_init__(self) -> None:
        for name in ("max_snapshot_bytes", "max_history_entries", "max_layers", "max_observations", "max_network_requests"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if isinstance(self.timeout_seconds, bool) or not isinstance(self.timeout_seconds, (int, float)) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")

    @classmethod
    def from_limits(cls, limits: ResourceLimits | Mapping[str, Any] | None) -> "DockerAcquisitionPolicy":
        if limits is None:
            return cls()
        if isinstance(limits, Mapping):
            limits = ResourceLimits.from_mapping(limits)
        if not isinstance(limits, ResourceLimits):
            raise TypeError("limits must be ResourceLimits or a mapping")
        return cls(
            max_snapshot_bytes=limits.max_snapshot_bytes,
            max_observations=limits.max_candidates,
            max_network_requests=limits.max_network_requests,
            timeout_seconds=float(limits.max_provider_timeout_seconds),
        )


@dataclass(frozen=True, slots=True)
class DockerAcquisitionResult:
    """Serializable acquisition output for later scheduler/provider integration."""

    status: str
    image_reference: str
    observations: tuple[Mapping[str, Any], ...] = ()
    identities: Mapping[str, Any] = field(default_factory=dict)
    image_metadata: Mapping[str, Any] = field(default_factory=dict)
    history: tuple[Mapping[str, Any], ...] = ()
    source_identity: Mapping[str, Any] = field(default_factory=dict)
    acquisition_event: Mapping[str, Any] = field(default_factory=dict)
    content_identity: Mapping[str, Any] | None = None
    snapshot_identity: Mapping[str, Any] | None = None
    evidence_references: tuple[Mapping[str, Any], ...] = ()
    provenance: Mapping[str, Any] = field(default_factory=dict)
    warnings: tuple[Mapping[str, Any], ...] = ()
    errors: tuple[Mapping[str, Any], ...] = ()
    resource_usage: Mapping[str, int] = field(default_factory=dict)
    elapsed_seconds: float = 0.0
    collection_metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_record(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "status": self.status,
            "image_reference": self.image_reference,
            "observations": [dict(item) for item in self.observations],
            "identities": dict(self.identities),
            "image_metadata": dict(self.image_metadata),
            "history": [dict(item) for item in self.history],
            "source_identity": dict(self.source_identity),
            "acquisition_event": dict(self.acquisition_event),
            "evidence_references": [dict(item) for item in self.evidence_references],
            "provenance": dict(self.provenance),
            "warnings": [dict(item) for item in self.warnings],
            "errors": [dict(item) for item in self.errors],
            "resource_usage": dict(self.resource_usage),
            "elapsed_seconds": self.elapsed_seconds,
            "collection_metadata": dict(self.collection_metadata),
        }
        if self.content_identity is not None:
            result["content_identity"] = dict(self.content_identity)
        if self.snapshot_identity is not None:
            result["snapshot_identity"] = dict(self.snapshot_identity)
        return result

    def to_provider_inputs(self) -> dict[str, Any]:
        """Return provider-neutral inputs without changing any frozen provider contract."""

        return {
            "docker_inspection": dict(self.image_metadata),
            "docker_history": [dict(item) for item in self.history],
            "image_identity": dict(self.identities),
            "observations": [dict(item) for item in self.observations],
            "provenance": dict(self.provenance),
            "evidence_references": [dict(item) for item in self.evidence_references],
            "raw_snapshot_ids": [self.snapshot_identity["snapshot_identity_id"]] if self.snapshot_identity else [],
            "collection_metadata": dict(self.collection_metadata),
        }


class DockerAcquisition:
    """Inspect one image through the Docker Engine API without mutation."""

    def __init__(
        self,
        transport: DockerTransport | None = None,
        *,
        endpoint: str | None = None,
        policy: DockerAcquisitionPolicy | None = None,
        limits: ResourceLimits | Mapping[str, Any] | None = None,
        allowed_endpoints: Sequence[str] = (),
        allowed_hosts: Sequence[str] = tuple(sorted(LOCAL_DOCKER_HOSTS)),
        allowed_unix_sockets: Sequence[str] = (DEFAULT_DOCKER_SOCKET,),
        clock: Callable[[], str] = _now,
    ) -> None:
        if transport is not None and endpoint is not None:
            raise ValueError("supply transport or endpoint, not both")
        self.policy = policy or DockerAcquisitionPolicy.from_limits(limits)
        self.clock = clock
        if transport is not None:
            self.endpoint = None
            self.transport = transport
        else:
            self.endpoint = DockerEndpoint.resolve(
                endpoint,
                allowed_endpoints=allowed_endpoints,
                allowed_hosts=allowed_hosts,
                allowed_unix_sockets=allowed_unix_sockets,
            )
            self.transport = (
                UnixSocketDockerTransport(self.endpoint.address)
                if self.endpoint.scheme == "unix"
                else HttpDockerTransport(self.endpoint)
            )

    def collect(
        self,
        image_reference: str,
        *,
        trivy_artifact_id: str | None = None,
        identity_expectations: Mapping[str, Any] | None = None,
        request_id: str | None = None,
        task_id: str | None = None,
        attempt_id: str | None = None,
        provenance: Mapping[str, Any] | None = None,
    ) -> DockerAcquisitionResult:
        started = time.monotonic()
        reference = _non_empty(image_reference, "image_reference")
        request_id = request_id or _deterministic_uuid("docker-request", {"image": reference, "endpoint": self._endpoint_display()})
        task_id = task_id or _deterministic_uuid("docker-task", {"request_id": request_id})
        attempt_id = attempt_id or _deterministic_uuid("docker-attempt", {"task_id": task_id})
        for value, field in ((request_id, "request_id"), (task_id, "task_id"), (attempt_id, "attempt_id")):
            validate_uuid_v4(value, field=field)
        base_lineage = self._lineage(reference, request_id, provenance)
        usage = {"network_requests": 0, "snapshot_bytes": 0, "observations": 0}
        try:
            inspect_path = f"/images/{quote(reference, safe="")}/json"
            inspect_raw = self._request(inspect_path, usage)
            inspect, inspect_bytes = _safe_json(inspect_raw, max_bytes=self.policy.max_snapshot_bytes, path=inspect_path)
        except DockerAcquisitionError as exc:
            return self._failure(reference, base_lineage, usage, exc, started, status="BLOCKED" if exc.code == "SOURCE_UNAVAILABLE" else "FAILED")

        try:
            identities = self._identities(inspect, trivy_artifact_id=trivy_artifact_id)
            self._check_identity_expectations(identities, identity_expectations)
        except DockerAcquisitionError as exc:
            return self._failure(reference, base_lineage, usage, exc, started, status="FAILED", identities=self._safe_identities(inspect, trivy_artifact_id))

        history: list[Mapping[str, Any]] = []
        warnings: list[Mapping[str, Any]] = []
        errors: list[Mapping[str, Any]] = []
        collection_metadata: dict[str, Any] = {"execution_performed": False, "transport": "docker", "read_only": True}
        status = "COLLECTED"
        history_bytes = b""
        if self.policy.include_history:
            history_path = f"/images/{quote(reference, safe="")}/history"
            if not self._can_request(usage):
                status = "PARTIAL"
                errors.append(self._error("POLICY_BLOCKED", "Docker history request exceeds max_network_requests", base_lineage, details={"path": history_path}))
            else:
                try:
                    history_raw = self._request(history_path, usage)
                    history_value, history_bytes = _safe_json(history_raw, max_bytes=self.policy.max_snapshot_bytes, path=history_path)
                    raw_history = history_value.get("history", history_value) if isinstance(history_value, Mapping) else history_value
                    if not isinstance(raw_history, list):
                        raise DockerAcquisitionError("SCHEMA_FAILED", "Docker history response must contain a list", details={"path": history_path})
                    if len(raw_history) > self.policy.max_history_entries:
                        history = [item for item in raw_history[: self.policy.max_history_entries] if isinstance(item, Mapping)]
                        collection_metadata.update({"history_truncated": True, "history_before_truncation": len(raw_history), "history_after_truncation": len(history)})
                        status = "PARTIAL"
                        warnings.append(self._warning("PARTIAL_RESULT", "Docker history was truncated by max_history_entries", base_lineage))
                    else:
                        history = [item for item in raw_history if isinstance(item, Mapping)]
                except DockerAcquisitionError as exc:
                    status = "PARTIAL"
                    errors.append(self._error(exc.code, str(exc), base_lineage, details=exc.details))

        total_snapshot_bytes = len(inspect_bytes) + len(history_bytes)
        usage["snapshot_bytes"] = total_snapshot_bytes
        content_raw = canonical_bytes({"inspect": inspect, "history": history})
        content_identity, snapshot_identity, acquisition_event, evidence_references = self._content_lineage(
            reference, request_id, base_lineage, content_raw, status
        )
        metadata = self._metadata(inspect, history)
        observations = self._observations(
            reference,
            identities,
            inspect,
            history,
            base_lineage,
            content_identity,
            snapshot_identity,
            attempt_id,
        )
        evidence_by_id = {item["evidence_reference_id"]: item for item in evidence_references}
        for observation in observations:
            evidence_id = observation["evidence_references"][0]
            evidence_by_id.setdefault(
                evidence_id,
                {
                    "evidence_reference_id": evidence_id,
                    "source_identity_id": observation["provenance"]["source_identity_id"],
                    "acquisition_event_id": observation["provenance"]["acquisition_event_id"],
                    "snapshot_identity_id": observation["provenance"]["snapshot_identity_id"],
                    "content_identity_id": observation["provenance"]["content_identity_id"],
                    "locator": observation["provenance"]["locator"],
                },
            )
        if len(observations) > self.policy.max_observations:
            before = len(observations)
            observations = observations[: self.policy.max_observations]
            status = "PARTIAL"
            collection_metadata.update({"output_truncated": True, "observations_before_truncation": before, "observations_after_truncation": len(observations), "truncation_reason": "max_observations"})
            warnings.append(self._warning("PARTIAL_RESULT", "Docker observations were truncated by max_observations", base_lineage))
        usage["observations"] = len(observations)
        if len(canonical_bytes({"observations": observations, "metadata": metadata})) > self.policy.max_snapshot_bytes:
            return self._failure(reference, base_lineage, usage, DockerResponseLimitError("Docker acquisition output exceeds max_snapshot_bytes"), started, status="BLOCKED", identities=identities)
        collection_metadata["serialized_output_bytes"] = len(canonical_bytes({"observations": observations, "metadata": metadata}))
        return DockerAcquisitionResult(
            status=status,
            image_reference=reference,
            observations=tuple(observations),
            identities=identities,
            image_metadata=metadata,
            history=tuple(history),
            source_identity=base_lineage["source_identity"],
            acquisition_event=acquisition_event,
            content_identity=content_identity,
            snapshot_identity=snapshot_identity,
            evidence_references=tuple(evidence_by_id.values()),
            provenance=base_lineage["provenance"],
            warnings=tuple(warnings),
            errors=tuple(errors),
            resource_usage=usage,
            elapsed_seconds=time.monotonic() - started,
            collection_metadata=collection_metadata,
        )

    def _endpoint_display(self) -> str:
        if self.endpoint is not None:
            return self.endpoint.display()
        return self.transport.__class__.__name__

    def _can_request(self, usage: Mapping[str, int]) -> bool:
        # A direct transport has no ResourceLimits object, so the conservative
        # two-call policy is represented by the response budget and history flag.
        return usage["network_requests"] < self.policy.max_network_requests

    def _request(self, path: str, usage: dict[str, int]) -> bytes | Mapping[str, Any]:
        if not self._can_request(usage):
            raise DockerResponseLimitError("Docker request count exceeds the bounded acquisition limit")
        usage["network_requests"] += 1
        return self.transport.request("GET", path, timeout_seconds=self.policy.timeout_seconds, max_response_bytes=self.policy.max_snapshot_bytes)

    def _identities(self, inspect: Mapping[str, Any], *, trivy_artifact_id: str | None) -> dict[str, Any]:
        local = inspect.get("Id", inspect.get("ID"))
        local_id = _digest(local, "Id") if local is not None else None
        repo_digests = inspect.get("RepoDigests", ())
        if not isinstance(repo_digests, list):
            raise DockerAcquisitionError("SCHEMA_FAILED", "Docker RepoDigests must be a list")
        manifest_digests: list[str] = []
        for value in repo_digests:
            if not isinstance(value, str) or "@" not in value:
                raise DockerAcquisitionError("SCHEMA_FAILED", "Docker RepoDigests contains a malformed entry")
            manifest_digests.append(_digest(value.rsplit("@", 1)[1], "RepoDigests"))
        explicit_index = inspect.get("IndexDigest", inspect.get("index_digest"))
        index_digest = _digest(explicit_index, "IndexDigest") if explicit_index is not None else None
        result: dict[str, Any] = {}
        if trivy_artifact_id is not None:
            result[TRIVY_ARTIFACT_ID] = _digest(trivy_artifact_id, TRIVY_ARTIFACT_ID)
        if local_id is not None:
            result[LOCAL_IMAGE_ID] = local_id
        if manifest_digests:
            result[REGISTRY_MANIFEST_DIGEST] = tuple(sorted(set(manifest_digests)))
        if index_digest is not None:
            result[REGISTRY_INDEX_DIGEST] = index_digest
        return result

    def _safe_identities(self, inspect: Mapping[str, Any], trivy_artifact_id: str | None) -> dict[str, Any]:
        try:
            return self._identities(inspect, trivy_artifact_id=trivy_artifact_id)
        except DockerAcquisitionError:
            return {TRIVY_ARTIFACT_ID: _digest(trivy_artifact_id, TRIVY_ARTIFACT_ID)} if trivy_artifact_id else {}

    def _check_identity_expectations(self, identities: Mapping[str, Any], expected: Mapping[str, Any] | None) -> None:
        if expected is None:
            return
        if not isinstance(expected, Mapping):
            raise DockerAcquisitionError("INVALID_REQUEST", "identity_expectations must be a mapping")
        for field, value in expected.items():
            if field not in {TRIVY_ARTIFACT_ID, LOCAL_IMAGE_ID, REGISTRY_MANIFEST_DIGEST, REGISTRY_INDEX_DIGEST}:
                raise DockerAcquisitionError("INVALID_REQUEST", "unsupported identity expectation", details={"field": field})
            expected_value = _digest(value, field)
            observed = identities.get(field)
            if observed is None:
                continue
            observed_values = observed if isinstance(observed, (tuple, list)) else (observed,)
            if expected_value not in observed_values:
                raise DockerAcquisitionError("IDENTITY_MISMATCH", "Docker image identity conflicts with the requested identity", details={"identity_kind": field, "expected": expected_value, "observed": list(observed_values)})

    def _metadata(self, inspect: Mapping[str, Any], history: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        metadata: dict[str, Any] = {}
        for key in ("Id", "RepoTags", "RepoDigests", "Created", "Architecture", "Variant", "Os", "Size", "VirtualSize"):
            if key in inspect:
                value = inspect[key]
                if key in {"RepoTags", "RepoDigests"} and isinstance(value, list):
                    value = list(value[: self.policy.max_layers])
                metadata[key] = value
        rootfs = inspect.get("RootFS")
        if isinstance(rootfs, Mapping):
            layers = rootfs.get("Layers")
            if isinstance(layers, list):
                metadata["RootFS"] = {"Type": rootfs.get("Type"), "Layers": list(layers[: self.policy.max_layers])}
                if len(layers) > self.policy.max_layers:
                    metadata["rootfs_layers_truncated"] = True
        if self.policy.include_config_metadata and isinstance(inspect.get("Config"), Mapping):
            config = inspect["Config"]
            safe = {key: config[key] for key in ("User", "WorkingDir", "ExposedPorts", "Volumes", "StopSignal") if key in config}
            if self.policy.include_labels and isinstance(config.get("Labels"), Mapping):
                safe["Labels"] = dict(list(config["Labels"].items())[: self.policy.max_layers])
            if self.policy.include_env_keys and isinstance(config.get("Env"), list):
                safe["EnvKeys"] = sorted({item.split("=", 1)[0] for item in config["Env"] if isinstance(item, str) and item.split("=", 1)[0]})
            if self.policy.include_command_metadata:
                for key in ("Entrypoint", "Cmd"):
                    if key in config:
                        safe[key] = config[key]
            metadata["Config"] = safe
        metadata["HistoryCount"] = len(history)
        return metadata

    def _lineage(self, reference: str, request_id: str, supplied: Mapping[str, Any] | None) -> dict[str, Any]:
        endpoint = self._endpoint_display()
        source_locator = {"kind": "uri", "value": f"docker://{endpoint.removeprefix('unix://')}"}
        seed = {"endpoint": endpoint, "image_reference": reference, "request_id": request_id}
        source_id = supplied.get("source_identity_id") if isinstance(supplied, Mapping) else None
        if source_id is None:
            source_id = _deterministic_uuid("docker-source", {"endpoint": endpoint})
        acquisition_id = supplied.get("acquisition_event_id") if isinstance(supplied, Mapping) else None
        if acquisition_id is None:
            acquisition_id = _deterministic_uuid("docker-acquisition", seed)
        for value, field in ((source_id, "source_identity_id"), (acquisition_id, "acquisition_event_id")):
            validate_uuid_v4(value, field=field)
        source = {
            "source_identity_id": source_id,
            "source_key": deterministic_hash_key({"source_type": "image", "authority": "docker-engine", "locator": source_locator}, key_type="source"),
            "source_type": "image",
            "authority": "docker-engine",
            "locator": source_locator,
            "trust": "unknown",
        }
        provenance = dict(supplied or {})
        provenance.update({"source_identity_id": source_id, "acquisition_event_id": acquisition_id})
        return {"source_identity": source, "provenance": provenance, "source_locator": source_locator, "seed": seed}

    def _content_lineage(self, reference: str, request_id: str, lineage: Mapping[str, Any], raw: bytes, status: str) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
        digest = _sha256_digest(raw)
        content_id = _deterministic_uuid("docker-content", {"digest": digest, "length": len(raw)})
        snapshot_id = _deterministic_uuid("docker-snapshot", {"content_id": content_id, "acquisition_id": lineage["provenance"]["acquisition_event_id"]})
        event_id = lineage["provenance"]["acquisition_event_id"]
        captured_at = self.clock()
        content = {"content_identity_id": content_id, "content_key": deterministic_hash_key({"digest": digest, "byte_length": len(raw)}, key_type="content"), "digest": digest, "byte_length": len(raw), "media_type": "application/json", "representation": "structured"}
        snapshot = {"snapshot_identity_id": snapshot_id, "snapshot_key": deterministic_hash_key({"acquisition_event_id": event_id, "content_identity_id": content_id, "snapshot_type": "parsed"}, key_type="snapshot"), "acquisition_event_id": event_id, "content_identity_id": content_id, "captured_at": captured_at, "snapshot_type": "parsed"}
        event = {"acquisition_event_id": event_id, "request_id": request_id, "source_identity_id": lineage["provenance"]["source_identity_id"], "method": "inspect", "started_at": captured_at, "completed_at": captured_at, "status": "succeeded" if status == "COLLECTED" else "partial", "attempt": 1, "request_fingerprint": deterministic_hash_key({"image_reference": reference, "endpoint": self._endpoint_display()}, key_type="request"), "transport": "docker", "notes": "read-only Docker Engine image inspect and history"}
        evidence = [{"evidence_reference_id": _deterministic_uuid("docker-evidence", {"snapshot_id": snapshot_id, "locator": "/images/inspect"}), "source_identity_id": lineage["provenance"]["source_identity_id"], "acquisition_event_id": event_id, "snapshot_identity_id": snapshot_id, "content_identity_id": content_id, "locator": _locator("/images/inspect") }]
        return content, snapshot, event, evidence

    def _observations(self, reference: str, identities: Mapping[str, Any], inspect: Mapping[str, Any], history: Sequence[Mapping[str, Any]], lineage: Mapping[str, Any], content: Mapping[str, Any], snapshot: Mapping[str, Any], attempt_id: str) -> list[dict[str, Any]]:
        attributes: dict[str, Any] = {"reference": reference}
        attributes.update({key: list(value) if isinstance(value, tuple) else value for key, value in identities.items()})
        proposal = {"discovery_ref": _deterministic_uuid("docker-image-proposal", attributes), "subject_kind": "target", "attributes": attributes}
        base_provenance = {"source_identity_id": lineage["provenance"]["source_identity_id"], "acquisition_event_id": lineage["provenance"]["acquisition_event_id"], "snapshot_identity_id": snapshot["snapshot_identity_id"], "content_identity_id": content["content_identity_id"]}
        records: list[tuple[str, dict[str, Any], str]] = [("target.image.reference", _typed_string(reference), "/RepoTags")]
        for field in (LOCAL_IMAGE_ID, TRIVY_ARTIFACT_ID, REGISTRY_MANIFEST_DIGEST, REGISTRY_INDEX_DIGEST):
            value = identities.get(field)
            values = value if isinstance(value, (tuple, list)) else ((value,) if value else ())
            for index, item in enumerate(values):
                records.append(("target.image.digest", _typed_digest(item), f"/{field}/{index}"))
        os_name = inspect.get("Os")
        architecture = inspect.get("Architecture")
        if isinstance(os_name, str) and os_name:
            records.append(("target.os.name", _typed_string(os_name), "/Os"))
        if isinstance(architecture, str) and architecture:
            records.append(("target.architecture", _typed_string(architecture), "/Architecture"))
        output: list[dict[str, Any]] = []
        for predicate, value, pointer in records:
            observation_provenance = dict(base_provenance)
            observation_provenance["locator"] = _locator(pointer)
            material = {"predicate": predicate, "subject": proposal, "value": value, "provenance": observation_provenance}
            evidence_id = _deterministic_uuid("docker-evidence", {"snapshot_id": snapshot["snapshot_identity_id"], "locator": pointer})
            output.append({"observation_id": _deterministic_uuid("docker-observation", material), "observation_key": deterministic_hash_key(material, key_type="observation"), "predicate": predicate, "value": value, "status": "OBSERVED", "observed_at": self.clock(), "origin_attempt_id": attempt_id, "subject_proposal": proposal, "provenance": observation_provenance, "evidence_references": [evidence_id]})
        return output

    def _error(self, code: str, message: str, lineage: Mapping[str, Any], *, details: Mapping[str, Any] | None = None) -> dict[str, Any]:
        return {"error_id": _deterministic_uuid("docker-error", {"code": code, "message": message, "details": details or {}}), "code": code, "message": message, "severity": "error", "occurred_at": self.clock(), "details": dict(details or {}), "provider_name": "docker-acquisition"}

    def _warning(self, code: str, message: str, lineage: Mapping[str, Any]) -> dict[str, Any]:
        return {"warning_id": _deterministic_uuid("docker-warning", {"code": code, "message": message}), "code": code, "message": message, "occurred_at": self.clock()}

    def _failure(self, reference: str, lineage: Mapping[str, Any], usage: Mapping[str, int], error: DockerAcquisitionError, started: float, *, status: str, identities: Mapping[str, Any] | None = None) -> DockerAcquisitionResult:
        event_id = lineage["provenance"]["acquisition_event_id"]
        return DockerAcquisitionResult(status=status, image_reference=reference, identities=dict(identities or {}), source_identity=lineage["source_identity"], acquisition_event={"acquisition_event_id": event_id, "request_id": lineage["seed"]["request_id"], "source_identity_id": lineage["provenance"]["source_identity_id"], "method": "inspect", "started_at": self.clock(), "status": "failed" if status == "FAILED" else "not_collected", "transport": "docker", "notes": "read-only Docker Engine acquisition"}, provenance={**lineage["provenance"], "source_locator": lineage["source_locator"]}, errors=(self._error(error.code, str(error), lineage, details=error.details),), resource_usage=dict(usage), elapsed_seconds=time.monotonic() - started, collection_metadata={"read_only": True, "execution_performed": False})


__all__ = [
    "DEFAULT_DOCKER_SOCKET",
    "DockerAcquisition",
    "DockerAcquisitionError",
    "DockerAcquisitionPolicy",
    "DockerAcquisitionResult",
    "DockerEndpoint",
    "DockerEndpointError",
    "DockerTransport",
    "DockerTransportError",
    "HttpDockerTransport",
    "LOCAL_IMAGE_ID",
    "REGISTRY_INDEX_DIGEST",
    "REGISTRY_MANIFEST_DIGEST",
    "TRIVY_ARTIFACT_ID",
    "UnixSocketDockerTransport",
]
