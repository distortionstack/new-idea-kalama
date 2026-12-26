from __future__ import annotations

import json
import unittest
from unittest.mock import Mock

from jsonschema import Draft202012Validator

from standalone_evidence_collector.acquisition.docker import (
    DockerAcquisition,
    DockerAcquisitionPolicy,
    DockerEndpoint,
    DockerEndpointError,
    UnixSocketDockerTransport,
)
from standalone_evidence_collector.providers.normalization import _definitions


LOCAL_ID = "sha256:" + "1" * 64
TRIVY_ID = "sha256:" + "2" * 64
MANIFEST_ID = "sha256:" + "3" * 64
INDEX_ID = "sha256:" + "4" * 64
LAYER_ID = "sha256:" + "5" * 64
REQUEST_ID = "00000000-0000-4000-8000-000000000101"
TASK_ID = "00000000-0000-4000-8000-000000000102"
ATTEMPT_ID = "00000000-0000-4000-8000-000000000103"


def inspect_payload() -> dict:
    return {
        "Id": LOCAL_ID,
        "RepoTags": ["example/image:1"],
        "RepoDigests": [f"example/image@{MANIFEST_ID}"],
        "IndexDigest": INDEX_ID,
        "Created": "2026-12-06T00:00:00Z",
        "Architecture": "amd64",
        "Os": "linux",
        "RootFS": {"Type": "layers", "Layers": [LAYER_ID]},
        "Config": {
            "Env": ["SAFE=value", "TOKEN=must-not-be-returned"],
            "WorkingDir": "/srv",
            "Cmd": ["/bin/server"],
        },
    }


class FakeDockerTransport:
    def __init__(self, responses: dict[str, object]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, str, float, int]] = []

    def request(self, method: str, path: str, *, timeout_seconds: float, max_response_bytes: int):
        self.calls.append((method, path, timeout_seconds, max_response_bytes))
        value = self.responses[path]
        if isinstance(value, BaseException):
            raise value
        return value


class DockerAcquisitionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixed_clock = lambda: "2026-12-06T00:00:00Z"

    def _collector(self, transport: FakeDockerTransport, **policy_overrides):
        policy = DockerAcquisitionPolicy(**policy_overrides)
        return DockerAcquisition(transport, policy=policy, clock=self.fixed_clock)

    def test_success_reads_only_inspect_and_history_and_separates_identity_kinds(self):
        transport = FakeDockerTransport(
            {
                "/images/example%2Fimage%3A1/json": inspect_payload(),
                "/images/example%2Fimage%3A1/history": [{"Id": "layer-1", "CreatedBy": "FROM scratch"}],
            }
        )
        result = self._collector(transport).collect(
            "example/image:1",
            trivy_artifact_id=TRIVY_ID,
            identity_expectations={
                "local_image_id": LOCAL_ID,
                "registry_manifest_digest": MANIFEST_ID,
                "registry_index_digest": INDEX_ID,
            },
            request_id=REQUEST_ID,
            task_id=TASK_ID,
            attempt_id=ATTEMPT_ID,
        )

        self.assertEqual("COLLECTED", result.status)
        self.assertEqual(TRIVY_ID, result.identities["trivy_artifact_id"])
        self.assertEqual(LOCAL_ID, result.identities["local_image_id"])
        self.assertEqual((MANIFEST_ID,), result.identities["registry_manifest_digest"])
        self.assertEqual(INDEX_ID, result.identities["registry_index_digest"])
        self.assertEqual(2, len(transport.calls))
        self.assertTrue(all(call[0] == "GET" for call in transport.calls))
        self.assertEqual(({"Id": "layer-1", "CreatedBy": "FROM scratch"},), result.history)
        self.assertEqual("linux", result.image_metadata["Os"])
        self.assertEqual(["SAFE", "TOKEN"], result.image_metadata["Config"]["EnvKeys"])
        self.assertNotIn("must-not-be-returned", json.dumps(result.to_record()))
        self.assertTrue(all(item["origin_attempt_id"] == ATTEMPT_ID for item in result.observations))
        reference_ids = {item["evidence_reference_id"] for item in result.evidence_references}
        self.assertTrue(all(item["evidence_references"][0] in reference_ids for item in result.observations))
        validator = Draft202012Validator({"$ref": "#/$defs/Observation", "$defs": _definitions()["$defs"]})
        self.assertFalse(list(error for observation in result.observations for error in validator.iter_errors(observation)))

    def test_permission_blocked_is_typed_and_keeps_provenance_without_observations(self):
        def denied_socket(*args, **kwargs):
            raise PermissionError("denied")

        transport = UnixSocketDockerTransport(socket_factory=denied_socket)
        result = DockerAcquisition(transport, clock=self.fixed_clock).collect("example/image:1")

        self.assertEqual("BLOCKED", result.status)
        self.assertEqual("SOURCE_UNAVAILABLE", result.errors[0]["code"])
        self.assertEqual((), result.observations)
        self.assertEqual("docker-engine", result.source_identity["authority"])
        self.assertIn("source_locator", result.provenance)
        self.assertEqual(1, result.resource_usage["network_requests"])

    def test_malformed_inspect_response_is_not_published(self):
        transport = FakeDockerTransport({"/images/example%2Fimage%3A1/json": b"{not-json"})
        result = self._collector(transport).collect("example/image:1")

        self.assertEqual("FAILED", result.status)
        self.assertEqual("PARSE_FAILED", result.errors[0]["code"])
        self.assertEqual((), result.observations)
        self.assertEqual((), result.history)

    def test_network_and_observation_limits_are_explicitly_bounded(self):
        transport = FakeDockerTransport(
            {
                "/images/example%2Fimage%3A1/json": inspect_payload(),
                "/images/example%2Fimage%3A1/history": [{"Id": "unused"}],
            }
        )
        result = self._collector(transport, max_network_requests=1, max_observations=1).collect("example/image:1")

        self.assertEqual("PARTIAL", result.status)
        self.assertEqual(1, len(transport.calls))
        self.assertEqual(1, len(result.observations))
        self.assertTrue(result.collection_metadata["output_truncated"])
        self.assertEqual("POLICY_BLOCKED", result.errors[0]["code"])
        self.assertTrue(result.warnings)

    def test_identity_conflict_is_not_resolved_successfully(self):
        transport = FakeDockerTransport({"/images/example%2Fimage%3A1/json": inspect_payload()})
        result = self._collector(transport).collect(
            "example/image:1",
            identity_expectations={"local_image_id": "sha256:" + "9" * 64},
        )

        self.assertEqual("FAILED", result.status)
        self.assertEqual("IDENTITY_MISMATCH", result.errors[0]["code"])
        self.assertEqual((), result.observations)
        self.assertEqual(LOCAL_ID, result.identities["local_image_id"])

    def test_endpoint_must_be_allowlisted(self):
        with self.assertRaises(DockerEndpointError):
            DockerEndpoint.resolve("https://docker.example.invalid:2376")
        endpoint = DockerEndpoint.resolve(
            "https://docker.example.invalid:2376",
            allowed_endpoints=("https://docker.example.invalid:2376",),
        )
        self.assertEqual("https", endpoint.scheme)


if __name__ == "__main__":
    unittest.main()
