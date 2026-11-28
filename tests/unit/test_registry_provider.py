import base64
import http.client
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from kalama.remediation.discovery.codec import artifact_from_dict, artifact_to_dict
from kalama.remediation.discovery.contracts import (
    DiscoveryRequest, PackageIdentity, ProviderStatus, RepositoryContext, ResourceKind,
    ResourceLocationStatus, ResourceRecord, VerificationLevel,
)
from kalama.remediation.discovery.registries import (
    MAX_METADATA_BYTES, MetadataResponse, PROVIDER_IDENTITY, RegistriesProvider,
    RegistryMetadataVerifier, _PinnedHTTPSConnection, _before_deadline, _public_addresses,
    _validate_url,
)
from kalama.remediation.discovery.service import RemediationDiscoveryService
from kalama.target.models import CommandResult


def request(ecosystem="npm", namespace=None, name="lodash", version="4.17.21",
            qualifiers=(), subpath=None):
    full = f"{namespace}/{name}" if namespace else name
    purl = f"pkg:{ecosystem}/{full}@{version}"
    return DiscoveryRequest(
        "request-1", "CVE-1", "occurrence-1", (), None, purl, purl,
        PackageIdentity(ecosystem, namespace, name, qualifiers, subpath),
        "0.0.1", version, RepositoryContext(), (),
    )


class FakeRunner:
    def __init__(self, payload=None, exit_code=0):
        self.payload = payload
        self.exit_code = exit_code
        self.calls = []

    def run(self, argv, *, timeout=None):
        self.calls.append((tuple(argv), timeout))
        if argv[-1] == "--version":
            return CommandResult(tuple(argv), 0, PROVIDER_IDENTITY + "\n")
        text = self.payload if isinstance(self.payload, str) else json.dumps(self.payload)
        return CommandResult(tuple(argv), self.exit_code, text, "secret stderr", text.encode())


def resolver_payload(req, url, filename, **changes):
    namespace = req.package.namespace
    if req.package.package_type == "maven" and namespace:
        package = f"{namespace}:{req.package.name}"
    else:
        if req.package.package_type == "npm" and namespace and not namespace.startswith("@"):
            namespace = "@" + namespace
        package = f"{namespace}/{req.package.name}" if namespace else req.package.name
    value = {
        "provider": PROVIDER_IDENTITY,
        "purl": req.normalized_purl,
        "ecosystem": req.package.package_type,
        "package": package,
        "requested_version": req.requested_fixed_version,
        "resolved_version": req.requested_fixed_version,
        "artifacts": [{"url": url, "filename": filename, "evidence": "REGISTRY_METADATA"}],
        "status": "FOUND",
        "errors": [],
    }
    value.update(changes)
    return value


class RegistriesProviderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.binary = Path(self.temp.name) / "registry-resolver"
        self.binary.write_text("stub")
        self.binary.chmod(0o700)

    def tearDown(self):
        self.temp.cleanup()

    def test_supported_ecosystems_and_unsupported_short_circuit(self):
        runner = FakeRunner()
        provider = RegistriesProvider(runner, str(self.binary))
        for ecosystem in ("maven", "npm", "pypi", "cargo"):
            self.assertTrue(provider.supports(request(ecosystem=ecosystem)))
        result = provider.discover(request(ecosystem="gem"))
        self.assertEqual(ProviderStatus.UNSUPPORTED, result.status)
        self.assertEqual([], runner.calls)

    def test_missing_or_unsafe_configuration_is_unavailable(self):
        req = request()
        non_executable = Path(self.temp.name) / "non-executable"
        non_executable.write_text("stub")
        for path in (None, "relative", str(Path(self.temp.name) / "missing")):
            result = RegistriesProvider(FakeRunner(), path).discover(req)
            self.assertEqual(ProviderStatus.UNAVAILABLE, result.status)
            self.assertEqual("PROVIDER_UNAVAILABLE", result.errors[0].code)
        result = RegistriesProvider(FakeRunner(), str(non_executable)).discover(req)
        self.assertEqual(ProviderStatus.UNAVAILABLE, result.status)

    def test_handshake_and_process_exit_fail_closed(self):
        req = request()

        class WrongVersionRunner(FakeRunner):
            def run(self, argv, *, timeout=None):
                if argv[-1] == "--version":
                    return CommandResult(tuple(argv), 0, "wrong provider\n")
                return super().run(argv, timeout=timeout)

        mismatch = RegistriesProvider(WrongVersionRunner(), str(self.binary)).discover(req)
        self.assertEqual("PROVIDER_VERSION_MISMATCH", mismatch.errors[0].code)
        for exit_code, code in ((124, "PROVIDER_TIMEOUT"), (127, "PROVIDER_UNAVAILABLE")):
            result = RegistriesProvider(
                FakeRunner({}, exit_code), str(self.binary)).discover(req)
            self.assertEqual(code, result.errors[0].code)

    def test_missing_exact_version_is_rejected_without_subprocess(self):
        runner = FakeRunner()
        req = request(version=None)
        result = RegistriesProvider(runner, str(self.binary)).discover(req)
        self.assertEqual(ProviderStatus.INVALID_REQUEST, result.status)
        self.assertEqual([], runner.calls)

    def test_custom_qualifier_is_rejected_without_subprocess(self):
        runner = FakeRunner()
        req = request(qualifiers=(("repository_url", "https://registry.example"),))
        result = RegistriesProvider(runner, str(self.binary)).discover(req)
        self.assertEqual(ProviderStatus.INVALID_REQUEST, result.status)
        self.assertEqual([], runner.calls)

    def test_exact_fixed_version_candidate_is_parsed(self):
        req = request()
        url = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
        runner = FakeRunner(resolver_payload(req, url, "lodash-4.17.21.tgz"))
        result = RegistriesProvider(runner, str(self.binary)).discover(req)
        self.assertEqual(ProviderStatus.RESOLVED, result.status)
        self.assertEqual(req.requested_fixed_version, result.resources[0].provider_resolved_version)
        self.assertEqual(ResourceLocationStatus.CANDIDATE_ONLY,
                         result.resources[0].location_status)
        self.assertEqual((str(self.binary), req.normalized_purl), runner.calls[1][0])

    def test_protocol_version_identity_and_size_fail_closed(self):
        req = request()
        url = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
        cases = (
            ("not-json", "PROVIDER_PROTOCOL_ERROR"),
            (json.dumps(resolver_payload(req, url, "x.tgz")) + "{}", "PROVIDER_PROTOCOL_ERROR"),
            (resolver_payload(req, url, "x.tgz", provider="wrong"), "PROVIDER_VERSION_MISMATCH"),
            (resolver_payload(req, url, "x.tgz", resolved_version="latest"),
             "PROVIDER_RESPONSE_MISMATCH"),
            ("x" * (256 * 1024 + 1), "PROVIDER_PROTOCOL_ERROR"),
        )
        for payload, code in cases:
            with self.subTest(code=code, payload_type=type(payload).__name__):
                result = RegistriesProvider(FakeRunner(payload), str(self.binary)).discover(req)
                self.assertEqual(code, result.errors[0].code)
                self.assertNotIn("secret stderr", result.errors[0].safe_message)

    def test_structured_not_found_and_timeout_are_distinct(self):
        req = request()
        not_found = {"provider": PROVIDER_IDENTITY, "status": "NOT_FOUND", "errors": [],
                     "ecosystem": req.package.package_type, "purl": req.normalized_purl,
                     "requested_version": req.requested_fixed_version,
                     "package": req.package.name}
        timeout = {"provider": PROVIDER_IDENTITY, "status": "PROVIDER_ERROR",
                   "errors": [{"kind": "TIMEOUT"}]}
        self.assertEqual(ProviderStatus.NOT_FOUND,
                         RegistriesProvider(FakeRunner(not_found, 1), str(self.binary)).discover(req).status)
        timed = RegistriesProvider(FakeRunner(timeout, 1), str(self.binary)).discover(req)
        self.assertEqual(ProviderStatus.UNAVAILABLE, timed.status)
        self.assertEqual("PROVIDER_TIMEOUT", timed.errors[0].code)

    def test_found_without_safe_artifacts_is_partial(self):
        req = request()
        payload = resolver_payload(req, "https://example.invalid/x", "x.tgz")
        result = RegistriesProvider(FakeRunner(payload), str(self.binary)).discover(req)
        self.assertEqual(ProviderStatus.PARTIAL, result.status)
        self.assertEqual((), result.resources)

    def test_non_remediation_metadata_and_maven_sources_are_not_promoted(self):
        req = request("maven", "org.example", "demo", "1.0.0")
        url = ("https://repo.maven.apache.org/maven2/org/example/demo/1.0.0/"
               "demo-1.0.0-sources.jar")
        payload = resolver_payload(
            req, url, "demo-1.0.0-sources.jar",
            repository_url="https://example.invalid/repository",
            documentation_url="https://example.invalid/docs")
        result = RegistriesProvider(FakeRunner(payload), str(self.binary)).discover(req)
        self.assertEqual(ResourceKind.PACKAGE_SOURCE_ARCHIVE, result.resources[0].kind)
        self.assertEqual(ResourceLocationStatus.CANDIDATE_ONLY,
                         result.resources[0].location_status)
        self.assertNotEqual(ResourceKind.BUILDABLE_SOURCE_TREE, result.resources[0].kind)
        self.assertIsNone(result.raw_evidence)


class RegistryMetadataVerifierTests(unittest.TestCase):
    def verify(self, req, resource, body, status=200):
        opener = lambda url, timeout: MetadataResponse(status, url, {}, body)
        artifact_opener = lambda url, timeout: MetadataResponse(200, url, {}, b"")
        return RegistryMetadataVerifier(
            opener, artifact_opener=artifact_opener).verify(req, resource)

    @staticmethod
    def resource(req, url, filename, kind=ResourceKind.BINARY_PACKAGE):
        return ResourceRecord("resource-1", req.package, req.requested_fixed_version,
                              req.requested_fixed_version, None, None, "registries",
                              PROVIDER_IDENTITY, kind, url,
                              ResourceLocationStatus.CANDIDATE_ONLY, filename)

    def assert_verified(self, updated, verification):
        self.assertEqual(ResourceLocationStatus.EVIDENCE_BACKED, updated.location_status)
        self.assertIn(VerificationLevel.METADATA_VERIFIED, verification.levels)
        self.assertFalse(verification.missing_evidence)

    def test_maven_exact_metadata_and_parent_inheritance(self):
        req = request("maven", "org.apache.commons", "commons-lang3", "3.12.0")
        url = ("https://repo.maven.apache.org/maven2/org/apache/commons/commons-lang3/"
               "3.12.0/commons-lang3-3.12.0.jar")
        body = b"""<project><parent><groupId>org.apache.commons</groupId><version>3.12.0</version></parent><artifactId>commons-lang3</artifactId></project>"""
        self.assert_verified(*self.verify(req, self.resource(req, url, "commons-lang3-3.12.0.jar"), body))

    def test_npm_scoped_exact_metadata(self):
        req = request("npm", "scope", "pkg", "1.2.3")
        url = "https://registry.npmjs.org/@scope/pkg/-/pkg-1.2.3.tgz"
        integrity = "sha512-" + base64.b64encode(b"a" * 64).decode()
        body = json.dumps({"name": "@scope/pkg", "version": "1.2.3",
                           "dist": {"tarball": url, "integrity": integrity,
                                    "shasum": "a" * 40}}).encode()
        updated, verification = self.verify(req, self.resource(req, url, "pkg-1.2.3.tgz"), body)
        self.assert_verified(updated, verification)
        self.assertEqual(["sha512", "sha1"],
                         [checksum.algorithm for checksum in updated.checksums])
        self.assertEqual(
            ["npm exact-version metadata dist.integrity",
             "npm exact-version metadata dist.shasum"],
            [checksum.provenance for checksum in updated.checksums])
        self.assertNotIn(VerificationLevel.CONTENT_VERIFIED, verification.levels)

    def test_npm_malformed_checksums_are_ignored_without_losing_metadata_verification(self):
        req = request()
        url = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
        body = json.dumps({"name": "lodash", "version": "4.17.21",
                           "dist": {"tarball": url, "integrity": "sha512-not-base64!",
                                    "shasum": "not-hex"}}).encode()
        updated, verification = self.verify(
            req, self.resource(req, url, "lodash-4.17.21.tgz"), body)
        self.assert_verified(updated, verification)
        self.assertEqual((), updated.checksums)

    def test_npm_sri_digest_length_matches_algorithm(self):
        for algorithm, size in (("sha256", 32), ("sha384", 48), ("sha512", 64)):
            with self.subTest(algorithm=algorithm):
                valid = f"{algorithm}-" + base64.b64encode(b"a" * size).decode()
                short = f"{algorithm}-" + base64.b64encode(b"a" * (size - 1)).decode()
                self.assertEqual(1, len(RegistryMetadataVerifier._integrity(valid, "test")))
                self.assertEqual((), RegistryMetadataVerifier._integrity(short, "test"))

    def test_pypi_name_normalization_and_file_checksum_binding(self):
        req = request("pypi", None, "typing_extensions", "4.8.0")
        url = "https://files.pythonhosted.org/packages/typing_extensions-4.8.0.tar.gz"
        body = json.dumps({"info": {"name": "Typing-Extensions", "version": "4.8.0"},
                           "urls": [{"url": url, "filename": "typing_extensions-4.8.0.tar.gz",
                                     "packagetype": "sdist",
                                     "digests": {"sha256": "a" * 64}}]}).encode()
        updated, verification = self.verify(
            req, self.resource(req, url, "typing_extensions-4.8.0.tar.gz"), body)
        self.assert_verified(updated, verification)
        self.assertEqual(ResourceKind.PACKAGE_SOURCE_ARCHIVE, updated.kind)
        self.assertEqual("a" * 64, updated.checksums[0].value)

    def test_pypi_distribution_kind_comes_only_from_exact_release_metadata(self):
        req = request("pypi", None, "demo", "1.0.0")
        cases = (("bdist_wheel", ResourceKind.BINARY_PACKAGE, True),
                 ("sdist", ResourceKind.PACKAGE_SOURCE_ARCHIVE, True),
                 ("bdist_egg", ResourceKind.BINARY_PACKAGE, False),
                 (None, ResourceKind.BINARY_PACKAGE, False))
        for package_type, expected_kind, verified in cases:
            with self.subTest(package_type=package_type):
                filename = "demo-1.0.0.zip"
                url = "https://files.pythonhosted.org/packages/" + filename
                item = {"url": url, "filename": filename, "digests": {}}
                if package_type is not None:
                    item["packagetype"] = package_type
                body = json.dumps({"info": {"name": "demo", "version": "1.0.0"},
                                   "urls": [item]}).encode()
                updated, verification = self.verify(req, self.resource(req, url, filename), body)
                self.assertEqual(expected_kind, updated.kind)
                self.assertEqual(verified,
                                 VerificationLevel.METADATA_VERIFIED in verification.levels)
                self.assertNotEqual(ResourceKind.BUILDABLE_SOURCE_TREE, updated.kind)

    def test_cargo_exact_version_and_download_binding(self):
        req = request("cargo", None, "serde", "1.0.197")
        url = "https://static.crates.io/crates/serde/serde-1.0.197.crate"
        body = json.dumps({"version": {"crate": "serde", "num": "1.0.197",
                                        "checksum": "a" * 64}}).encode()
        updated, verification = self.verify(
            req, self.resource(req, url, "serde-1.0.197.crate",
                               ResourceKind.PACKAGE_SOURCE_ARCHIVE), body)
        self.assert_verified(updated, verification)
        self.assertEqual("a" * 64, updated.checksums[0].value)
        self.assertEqual(ResourceKind.PACKAGE_SOURCE_ARCHIVE, updated.kind)
        self.assertNotEqual(ResourceKind.BUILDABLE_SOURCE_TREE, updated.kind)

    def test_maven_checksum_sidecar_is_optional_and_artifact_specific(self):
        req = request("maven", "org.example", "demo", "1.0.0")
        url = "https://repo.maven.apache.org/maven2/org/example/demo/1.0.0/demo-1.0.0.jar"
        pom = (b"<project><groupId>org.example</groupId><artifactId>demo</artifactId>"
               b"<version>1.0.0</version></project>")
        sha256 = "a" * 64

        def opener(endpoint, timeout):
            if endpoint.endswith(".pom"):
                return MetadataResponse(200, endpoint, {}, pom)
            if endpoint.endswith(".sha256"):
                return MetadataResponse(200, endpoint, {}, sha256.encode())
            return MetadataResponse(404, endpoint, {}, b"")

        verifier = RegistryMetadataVerifier(
            opener, artifact_opener=lambda endpoint, timeout: MetadataResponse(
                200, endpoint, {}, b""))
        updated, verification = verifier.verify(
            req, self.resource(req, url, "demo-1.0.0.jar"))
        self.assert_verified(updated, verification)
        self.assertEqual(("sha256", sha256, url + ".sha256"),
                         (updated.checksums[0].algorithm, updated.checksums[0].value,
                          updated.checksums[0].provenance))

    def test_maven_checksum_falls_back_only_when_sha256_is_absent(self):
        req = request("maven", "org.example", "demo", "1.0.0")
        url = "https://repo.maven.apache.org/maven2/org/example/demo/1.0.0/demo-1.0.0.jar"
        pom = (b"<project><groupId>org.example</groupId><artifactId>demo</artifactId>"
               b"<version>1.0.0</version></project>")

        def opener(endpoint, timeout):
            if endpoint.endswith(".pom"):
                return MetadataResponse(200, endpoint, {}, pom)
            if endpoint.endswith(".sha256"):
                return MetadataResponse(404, endpoint, {}, b"")
            return MetadataResponse(200, endpoint, {}, ("b" * 40).encode())

        updated, verification = RegistryMetadataVerifier(
            opener, artifact_opener=lambda endpoint, timeout: MetadataResponse(
                200, endpoint, {}, b"")).verify(
                    req, self.resource(req, url, "demo-1.0.0.jar"))
        self.assert_verified(updated, verification)
        self.assertEqual("sha1", updated.checksums[0].algorithm)
        self.assertEqual(url + ".sha1", updated.checksums[0].provenance)

    def test_maven_checksum_rejects_same_host_redirect_without_sha1_fallback(self):
        req = request("maven", "org.example", "demo", "1.0.0")
        url = "https://repo.maven.apache.org/maven2/org/example/demo/1.0.0/demo-1.0.0.jar"
        pom = (b"<project><groupId>org.example</groupId><artifactId>demo</artifactId>"
               b"<version>1.0.0</version></project>")
        sidecars = []

        def opener(endpoint, timeout):
            if endpoint.endswith(".pom"):
                return MetadataResponse(200, endpoint, {}, pom)
            sidecars.append(endpoint)
            if endpoint.endswith(".sha256"):
                redirected = "https://repo.maven.apache.org/maven2/other/artifact.sha256"
                return MetadataResponse(200, redirected, {}, ("a" * 64).encode())
            return MetadataResponse(200, endpoint, {}, ("b" * 40).encode())

        updated, verification = RegistryMetadataVerifier(
            opener, artifact_opener=lambda endpoint, timeout: MetadataResponse(
                200, endpoint, {}, b"")).verify(
                    req, self.resource(req, url, "demo-1.0.0.jar"))
        self.assert_verified(updated, verification)
        self.assertEqual((), updated.checksums)
        self.assertEqual([url + ".sha256"], sidecars)

    def test_http_client_protocol_failures_are_nonfatal(self):
        req = request()
        url = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
        resource = self.resource(req, url, "lodash-4.17.21.tgz")
        failures = (http.client.HTTPException("protocol failure"),
                    http.client.BadStatusLine("bad status"),
                    http.client.IncompleteRead(b"partial", 10))
        for failure in failures:
            with self.subTest(failure=type(failure).__name__):
                verifier = RegistryMetadataVerifier(
                    Mock(side_effect=failure), artifact_opener=Mock())
                updated, verification = verifier.verify(req, resource)
                self.assertEqual(ResourceLocationStatus.CANDIDATE_ONLY,
                                 updated.location_status)
                self.assertTrue(verification.missing_evidence)
                self.assertIsNone(verifier.version_absence_evidence(req))

    def test_mismatch_malformed_unsafe_xml_and_oversize_stay_candidate_only(self):
        req = request()
        url = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
        resource = self.resource(req, url, "lodash-4.17.21.tgz")
        bodies = (
            json.dumps({"name": "other", "version": "4.17.21",
                        "dist": {"tarball": url}}).encode(),
            b"not-json",
            b"x" * (MAX_METADATA_BYTES + 1),
        )
        for body in bodies:
            updated, verification = self.verify(req, resource, body)
            self.assertEqual(ResourceLocationStatus.CANDIDATE_ONLY, updated.location_status)
            self.assertNotIn(VerificationLevel.METADATA_VERIFIED, verification.levels)

    def test_maven_unsafe_xml_stays_candidate_only(self):
        req = request("maven", "org.example", "demo", "1.0.0")
        url = "https://repo.maven.apache.org/maven2/org/example/demo/1.0.0/demo-1.0.0.jar"
        body = b'<!DOCTYPE x [<!ENTITY leak SYSTEM "file:///etc/passwd">]><project>&leak;</project>'
        updated, verification = self.verify(req, self.resource(req, url, "demo-1.0.0.jar"), body)
        self.assertEqual(ResourceLocationStatus.CANDIDATE_ONLY, updated.location_status)
        self.assertNotIn(VerificationLevel.METADATA_VERIFIED, verification.levels)

    def test_maven_pom_packaging_does_not_verify_jar(self):
        req = request("maven", "org.example", "demo", "1.0.0")
        url = "https://repo.maven.apache.org/maven2/org/example/demo/1.0.0/demo-1.0.0.jar"
        body = b"""<project><groupId>org.example</groupId><artifactId>demo</artifactId><version>1.0.0</version><packaging>pom</packaging></project>"""
        updated, verification = self.verify(req, self.resource(req, url, "demo-1.0.0.jar"), body)
        self.assertEqual(ResourceLocationStatus.CANDIDATE_ONLY, updated.location_status)
        self.assertNotIn(VerificationLevel.METADATA_VERIFIED, verification.levels)

    def test_url_boundary_rejects_unsafe_forms(self):
        hosts = frozenset({"registry.npmjs.org"})
        for url in (
            "http://registry.npmjs.org/x", "https://user@registry.npmjs.org/x",
            "https://registry.npmjs.org:444/x", "https://evilregistry.npmjs.org/x",
            "https://registry.npmjs.org/%252e%252e/x",
        ):
            self.assertFalse(_validate_url(url, hosts), url)
        self.assertTrue(_validate_url("https://registry.npmjs.org/x", hosts))

    def test_404_returns_structured_authoritative_absence_evidence(self):
        req = request()
        evidence = RegistryMetadataVerifier(
            lambda url, timeout: MetadataResponse(404, url, {}, b"")).version_absence_evidence(req)
        self.assertEqual(404, evidence["http_status"])
        self.assertEqual("VERIFIED", evidence["status"])
        self.assertIn("registry.npmjs.org", evidence["source"])
        self.assertIsNone(RegistryMetadataVerifier(
            lambda url, timeout: MetadataResponse(429, url, {}, b"")).version_absence_evidence(req))

    def test_connection_uses_validated_dns_answer_and_ignores_proxy_environment(self):
        public = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        private = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        with patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:8080"}), patch(
                "socket.getaddrinfo", side_effect=(public, private)) as resolve:
            addresses = _public_addresses("registry.npmjs.org")
            self.assertEqual(("93.184.216.34",), addresses)
            self.assertEqual(1, resolve.call_count)
        deadline = time.monotonic() + 1.0
        connection = _PinnedHTTPSConnection("registry.npmjs.org", addresses, deadline)
        fake_socket = Mock()
        with patch("socket.create_connection", return_value=fake_socket) as connect, patch.object(
                connection._context, "wrap_socket", return_value=fake_socket):
            connection.connect()
        self.assertEqual(("93.184.216.34", 443), connect.call_args.args[0])
        self.assertGreater(connect.call_args.args[1], 0)
        self.assertLessEqual(connect.call_args.args[1], 1.0)

    def test_connection_shares_deadline_across_ip_attempts(self):
        with patch("kalama.remediation.discovery.registries.time.monotonic",
                   side_effect=(0.0, 1.0, 4.0)):
            connection = _PinnedHTTPSConnection(
                "registry.npmjs.org", ("93.184.216.34", "93.184.216.35"), 10.0)
            with patch("socket.create_connection",
                       side_effect=OSError("unreachable")) as connect:
                with self.assertRaises(OSError):
                    connection.connect()
        self.assertEqual([9.0, 6.0], [call.args[1] for call in connect.call_args_list])

    def test_dns_resolution_is_bounded_by_request_deadline(self):
        release = threading.Event()
        try:
            with patch("socket.getaddrinfo", side_effect=lambda *args, **kwargs: release.wait()):
                with self.assertRaises(TimeoutError):
                    _public_addresses("registry.npmjs.org", time.monotonic() + 0.01)
        finally:
            release.set()

    def test_redirects_share_one_request_deadline(self):
        responses = [
            Mock(status=302, getheaders=lambda: [("Location", "/next")],
                 read=lambda size: b""),
            Mock(status=200, getheaders=lambda: [], read=lambda size: b"{}"),
        ]
        sockets = [Mock(), Mock()]
        deadlines = []

        class FakeTimer:
            def __init__(self, delay, callback):
                pass

            def start(self):
                pass

            def cancel(self):
                pass

        class FakeConnection:
            def __init__(self, host, addresses, deadline):
                deadlines.append(deadline)
                self.sock = sockets[len(deadlines) - 1]

            def request(self, method, path, headers):
                pass

            def getresponse(self):
                return responses.pop(0)

            def close(self):
                pass

        verifier = RegistryMetadataVerifier()
        with patch("kalama.remediation.discovery.registries._public_addresses",
                   return_value=("93.184.216.34",)), patch(
                "kalama.remediation.discovery.registries._PinnedHTTPSConnection",
                FakeConnection), patch(
                "kalama.remediation.discovery.registries.threading.Timer", FakeTimer), patch(
                "kalama.remediation.discovery.registries.time.monotonic",
                side_effect=range(100, 109)):
            response = verifier._request(
                "https://registry.npmjs.org/start", 15.0, "GET")
        self.assertEqual(200, response.status)
        self.assertEqual([115.0, 115.0], deadlines)

    def test_header_or_body_completion_after_deadline_is_rejected(self):
        class FakeTimer:
            def __init__(self, delay, callback):
                self.delay, self.callback = delay, callback

            def start(self):
                pass

            def cancel(self):
                pass

        for late_operation in ("header", "body"):
            with self.subTest(late_operation=late_operation):
                response = Mock(status=200, getheaders=lambda: [], read=lambda size: b"{}")

                class FakeConnection:
                    sock = Mock()

                    def __init__(self, host, addresses, deadline):
                        pass

                    def request(self, method, path, headers):
                        pass

                    def getresponse(self):
                        return response

                    def close(self):
                        pass

                # The operation completes, but only after the absolute deadline.
                ticks = ((0.0, 0.0, 2.0) if late_operation == "header"
                         else (0.0, 0.0, 0.0, 0.0, 2.0))
                verifier = RegistryMetadataVerifier()
                with patch("kalama.remediation.discovery.registries._public_addresses",
                           return_value=("93.184.216.34",)), patch(
                        "kalama.remediation.discovery.registries._PinnedHTTPSConnection",
                        FakeConnection), patch(
                        "kalama.remediation.discovery.registries.threading.Timer", FakeTimer), patch(
                        "kalama.remediation.discovery.registries.time.monotonic",
                        side_effect=ticks):
                    with self.assertRaises(TimeoutError):
                        verifier._request("https://registry.npmjs.org/start", 1.0, "GET")

    def test_deadline_shutdown_interrupts_slow_header_and_body_reads(self):
        probe, probe_peer = socket.socketpair()
        try:
            try:
                probe.shutdown(socket.SHUT_RDWR)
            except PermissionError:
                self.skipTest("runtime forbids socket shutdown")
        finally:
            probe.close()
            probe_peer.close()

        class Connection:
            def __init__(self, sock):
                self.sock = sock

            def close(self):
                self.sock.close()

        for operation in ("header", "body"):
            with self.subTest(operation=operation):
                client, peer = socket.socketpair()
                try:
                    started = time.monotonic()
                    with self.assertRaises(TimeoutError):
                        _before_deadline(Connection(client), started + 0.05,
                                         lambda: client.recv(1))
                    self.assertLess(time.monotonic() - started, 0.5)
                finally:
                    peer.close()


class RegistryProductionIntegrationTests(unittest.TestCase):
    def test_runtime_passes_explicit_resolver_configuration(self):
        from kalama.runtime import ProductionRuntime
        with tempfile.TemporaryDirectory() as directory, patch.dict(
                os.environ, {"KALAMA_REGISTRY_RESOLVER": "/opt/kalama/registry-resolver"}), patch(
                "kalama.runtime.RemediationDiscoveryService") as service:
            runtime = ProductionRuntime(Path(directory))
            runtime._patch_plan_provider(type("State", (), {"target": None})())
            self.assertEqual(
                "/opt/kalama/registry-resolver",
                service.call_args.kwargs["registry_resolver_path"])

    def test_provider_stats_report_configuration_not_unverified_availability(self):
        service = RemediationDiscoveryService(
            runner=FakeRunner(), registry_resolver_path="/configured/resolver")
        self.assertTrue(service.provider_stats["registries"]["configured"])
        self.assertNotIn("available", service.provider_stats["registries"])

    def test_discover_bundle_uses_fixed_version_and_round_trips(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "resolver"
            binary.write_text("stub")
            binary.chmod(0o700)
            original = "pkg:npm/lodash@4.17.20"
            fixed = "4.17.21"
            fixed_purl = "pkg:npm/lodash@4.17.21"
            req = request()
            url = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
            runner = FakeRunner(resolver_payload(req, url, "lodash-4.17.21.tgz",
                                                 purl=fixed_purl))
            metadata = json.dumps({"name": "lodash", "version": fixed,
                                   "dist": {"tarball": url}}).encode()
            service = RemediationDiscoveryService(
                runner=runner, registry_resolver_path=str(binary),
                metadata_opener=lambda endpoint, timeout: MetadataResponse(
                    200, endpoint, {}, metadata))
            occurrence = {"canonical_cve_id": "CVE-1", "package_uid": "uid-1",
                          "package_name": "lodash", "package_purl": original,
                          "installed_version": "4.17.20", "fixed_versions": [fixed],
                          "result_class": "lang-pkgs", "result_type": "npm"}
            _, results = service.discover_bundle(["CVE-1"], [occurrence])
            self.assertEqual(fixed_purl, results[0].request.normalized_purl)
            self.assertEqual("DISCOVERED", results[0].status.value)
            self.assertEqual(2, len(results[0].provider_results))
            artifact = artifact_to_dict("run-1", results)
            decoded = artifact_from_dict(artifact)
            self.assertEqual(results[0].to_dict(), decoded[0].to_dict())

    def test_not_found_serializes_authoritative_404_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "resolver"
            binary.write_text("stub")
            binary.chmod(0o700)
            req = request()
            payload = {"provider": PROVIDER_IDENTITY, "status": "NOT_FOUND", "errors": [],
                       "ecosystem": "npm", "purl": req.normalized_purl,
                       "requested_version": req.requested_fixed_version,
                       "package": "lodash"}
            service = RemediationDiscoveryService(
                runner=FakeRunner(payload, 1), registry_resolver_path=str(binary),
                metadata_opener=lambda url, timeout: MetadataResponse(404, url, {}, b""))
            occurrence = {"canonical_cve_id": "CVE-1", "package_uid": "uid-1",
                          "package_name": "lodash", "package_purl": "pkg:npm/lodash@0.0.1",
                          "installed_version": "0.0.1", "fixed_versions": ["4.17.21"],
                          "result_class": "lang-pkgs", "result_type": "npm"}
            _, results = service.discover_bundle(["CVE-1"], [occurrence])
            encoded = artifact_to_dict("run-1", results)
            registry = encoded["results"][0]["provider_results"][-1]
            self.assertEqual(404, registry["raw_evidence"]["http_status"])
            self.assertEqual("AUTHORITATIVE_VERSION_ABSENCE",
                             registry["raw_evidence"]["kind"])

    def test_incomplete_metadata_response_does_not_make_discovery_fatal(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "resolver"
            binary.write_text("stub")
            binary.chmod(0o700)
            req = request()
            url = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
            service = RemediationDiscoveryService(
                runner=FakeRunner(resolver_payload(req, url, "lodash-4.17.21.tgz")),
                registry_resolver_path=str(binary),
                metadata_opener=Mock(side_effect=http.client.IncompleteRead(b"partial", 10)))
            occurrence = {"canonical_cve_id": "CVE-1", "package_uid": "uid-1",
                          "package_name": "lodash", "package_purl": "pkg:npm/lodash@0.0.1",
                          "installed_version": "0.0.1", "fixed_versions": ["4.17.21"],
                          "result_class": "lang-pkgs", "result_type": "npm"}
            _, results = service.discover_bundle(["CVE-1"], [occurrence])
            self.assertEqual("PARTIAL", results[0].status.value)
            self.assertFalse(any(
                VerificationLevel.METADATA_VERIFIED in item.levels
                for item in results[0].verification_results))


if __name__ == "__main__":
    unittest.main()
