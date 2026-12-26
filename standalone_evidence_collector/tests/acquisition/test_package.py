import hashlib
import json
import gzip
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from standalone_evidence_collector.acquisition.package import (
    PackageAcquisitionPolicy,
    PackageAcquirer,
    _debian_version_compare,
    acquire_package_evidence,
)


DPKG_STATUS = """Package: apache2
Status: install ok installed
Version: 2.4.10-10+deb8u12
Architecture: amd64

Package: unused
Status: deinstall ok config-files
Version: 1.0
"""


class _CandidateHandler(BaseHTTPRequestHandler):
    payload = b'{"packages":[{"name":"apache2","versions":["2.4.10-10+deb8u16"],"repository":"https://deb.example.invalid"}]}'

    def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler API
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.payload)))
        self.end_headers()
        self.wfile.write(self.payload)

    def log_message(self, *_args):
        return


class PackageAcquisitionTests(unittest.TestCase):
    def _policy(self, root: Path, **overrides):
        return PackageAcquisitionPolicy(allowed_roots=(str(root),), **overrides)

    def _request(self, root: Path, metadata: Path | None = None, **extra):
        value = {"rootfs": str(root), "package_name": "apache2"}
        if metadata is not None:
            value["candidate_metadata_paths"] = [str(metadata)]
        value.update(extra)
        return value

    def test_dpkg_installed_and_local_candidate_records_are_provider_compatible(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "var/lib/dpkg").mkdir(parents=True)
            (root / "var/lib/dpkg/status").write_text(DPKG_STATUS, encoding="utf-8")
            metadata = root / "candidate.json"
            metadata.write_text(json.dumps({"packages": [{"name": "apache2", "versions": ["2.4.10-10+deb8u16"]}]}), encoding="utf-8")

            result = acquire_package_evidence(self._request(root, metadata), policy=self._policy(root))

            self.assertEqual("COLLECTED", result["status"])
            self.assertEqual(["apache2"], [item["name"] for item in result["package_context"]])
            self.assertEqual("dpkg", result["package_context"][0]["manager"])
            self.assertEqual("2.4.10-10+deb8u12", result["package_context"][0]["version"])
            self.assertEqual("2.4.10-10+deb8u16", result["candidate_availability"][0]["available_version"])
            self.assertEqual(result["package_context"], result["installed_facts"])
            self.assertEqual(result["availability"], result["candidate_availability"])
            self.assertEqual("file_path", result["package_context"][0]["provenance"]["locator"]["kind"])
            self.assertEqual(64, len(result["package_context"][0]["content_sha256"]))
            self.assertTrue(result["collection_metadata"]["read_only"])
            self.assertFalse(result["collection_metadata"]["execution_performed"])

    def test_debian_candidates_include_fixed_and_newer_versions_but_not_older(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "var/lib/dpkg").mkdir(parents=True)
            (root / "var/lib/dpkg/status").write_text(DPKG_STATUS, encoding="utf-8")
            metadata = root / "candidate.json"
            metadata.write_text(json.dumps({"packages": [{"name": "apache2", "versions": ["2.4.10-10+deb8u18", "2.4.10-10+deb8u12", "2.4.10-10+deb8u16"]}]}), encoding="utf-8")

            result = acquire_package_evidence(
                self._request(root, metadata, package_manager="dpkg", candidate_version="2.4.10-10+deb8u16"),
                policy=self._policy(root),
            )

            self.assertEqual(
                ["2.4.10-10+deb8u16", "2.4.10-10+deb8u18"],
                [item["available_version"] for item in result["availability"]],
            )

    def test_debian_candidate_comparison_uses_epoch_and_tilde_ordering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            metadata = root / "candidate.json"
            metadata.write_text(json.dumps({"packages": [{"name": "apache2", "versions": ["1:2.0~rc1-1", "1:2.0-1", "2:1.0-1"]}]}), encoding="utf-8")

            result = acquire_package_evidence(
                {"package_name": "apache2", "candidate_metadata_paths": [str(metadata)], "package_manager": "dpkg", "candidate_version": "1:2.0~rc1-1"},
                policy=self._policy(root),
            )

            self.assertEqual(
                ["1:2.0-1", "1:2.0~rc1-1", "2:1.0-1"],
                [item["available_version"] for item in result["availability"]],
            )
            self.assertLess(_debian_version_compare("1:2.0~rc1-1", "1:2.0-1"), 0)

    def test_compressed_debian_metadata_is_parsed_without_changing_provenance_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = b"Package: apache2\nVersion: 2.4.10-10+deb8u16\n\n"
            metadata = root / "Packages.gz"
            metadata.write_bytes(gzip.compress(payload))
            result = acquire_package_evidence(
                {"package_name": "apache2", "candidate_metadata_paths": [str(metadata)], "candidate_version": "2.4.10-10+deb8u16"},
                policy=self._policy(root),
            )

            self.assertEqual("2.4.10-10+deb8u16", result["availability"][0]["available_version"])
            self.assertEqual("file_path", result["availability"][0]["provenance"]["locator"]["kind"])

    def test_apk_database_and_repository_metadata_are_read_without_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lib/apk/db").mkdir(parents=True)
            (root / "lib/apk/db/installed").write_text("P:openssl\nV:3.1.4\nA:x86_64\n\n", encoding="utf-8")
            (root / "etc").mkdir()
            (root / "etc/apk").mkdir()
            (root / "etc/apk/repositories").write_text("https://apk.example.invalid/v3/main\n", encoding="utf-8")

            result = PackageAcquirer(self._policy(root)).acquire({"rootfs": str(root), "package_name": "openssl"})

            self.assertEqual("PARTIAL", result["status"])
            self.assertEqual("apk", result["package_context"][0]["manager"])
            self.assertEqual("https://apk.example.invalid/v3/main", result["package_context"][0]["repository"])
            self.assertIn("package.available_version", {item["predicate"] for item in result["gaps"]})

    def test_rpm_db_is_detected_but_unsupported_binary_is_unknown_not_fabricated(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "var/lib/rpm").mkdir(parents=True)
            (root / "var/lib/rpm/Packages").write_bytes(b"rpm-binary-placeholder")

            result = PackageAcquirer(self._policy(root)).acquire({"rootfs": str(root), "package_name": "openssl"})

            self.assertEqual("UNKNOWN", result["status"])
            self.assertEqual(["rpm"], result["collection_metadata"]["detected_package_managers"])
            self.assertEqual([], result["package_context"])
            self.assertTrue(any("rpm database" in item["message"] for item in result["warnings"]))

    def test_http_candidate_requires_exact_allowlisted_host_and_is_bounded(self):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", 0), _CandidateHandler)
        except PermissionError:
            self.skipTest("sandbox does not permit a local HTTP listener")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                url = f"http://127.0.0.1:{server.server_port}/metadata.json"
                result = PackageAcquirer(self._policy(root, allowed_http_hosts=("127.0.0.1",))).acquire(
                    {"package_name": "apache2", "candidate_urls": [url]}
                )
                self.assertEqual("PARTIAL", result["status"])
                self.assertEqual("2.4.10-10+deb8u16", result["availability"][0]["available_version"])
                self.assertEqual(1, result["collection_metadata"]["resource_usage"]["network_requests"])
                self.assertGreater(result["collection_metadata"]["resource_usage"]["download_bytes"], 0)

                blocked = PackageAcquirer(self._policy(root)).acquire(
                    {"package_name": "apache2", "candidate_urls": [url]}
                )
                self.assertEqual("BLOCKED", blocked["status"])
                self.assertEqual("POLICY_BLOCKED", blocked["errors"][0]["code"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_path_escape_symlink_and_oversized_source_are_blocked(self):
        with tempfile.TemporaryDirectory() as allowed_tmp, tempfile.TemporaryDirectory() as outside_tmp:
            allowed = Path(allowed_tmp)
            outside = Path(outside_tmp) / "candidate.json"
            outside.write_text("{}", encoding="utf-8")
            link = allowed / "candidate.json"
            link.symlink_to(outside)

            escaped = PackageAcquirer(self._policy(allowed)).acquire(
                {"package_name": "apache2", "candidate_metadata_paths": [str(link)]}
            )
            self.assertEqual("BLOCKED", escaped["status"])
            self.assertTrue(any(item["code"] == "POLICY_BLOCKED" for item in escaped["errors"]))

            oversized = allowed / "large.json"
            oversized.write_text("{" + "x" * 100 + "}", encoding="utf-8")
            limited = PackageAcquirer(self._policy(allowed, max_file_bytes=16)).acquire(
                {"package_name": "apache2", "candidate_metadata_paths": [str(oversized)]}
            )
            self.assertEqual("BLOCKED", limited["status"])
            self.assertTrue(any(item["code"] == "POLICY_BLOCKED" for item in limited["errors"]))

    def test_candidate_limit_is_explicitly_truncated_and_missing_sources_are_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            metadata = root / "candidate.json"
            metadata.write_text(json.dumps({"packages": [{"name": "apache2", "versions": ["1", "2", "3"]}]}), encoding="utf-8")
            result = PackageAcquirer(self._policy(root, max_candidates=2)).acquire(
                {"package_name": "apache2", "candidate_metadata_paths": [str(metadata)]}
            )
            self.assertEqual("PARTIAL", result["status"])
            self.assertEqual(2, len(result["candidate_availability"]))
            self.assertTrue(any("truncated" in item["message"] for item in result["warnings"]))

            missing = PackageAcquirer(self._policy(root)).acquire({"package_name": "apache2"})
            self.assertEqual("UNKNOWN", missing["status"])
            self.assertTrue(any(item["code"] == "UNKNOWN_VALUE" for item in missing["warnings"]))
            self.assertTrue(any(item["predicate"] == "package.available_version" for item in missing["gaps"]))

    def test_not_found_is_negative_candidate_evidence_and_output_is_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            metadata = root / "candidate.json"
            metadata.write_text(json.dumps({"packages": [{"name": "other", "versions": ["1"]}]}), encoding="utf-8")
            request = {"package_name": "apache2", "candidate_metadata_paths": [str(metadata)]}
            first = PackageAcquirer(self._policy(root)).acquire(request)
            second = PackageAcquirer(self._policy(root)).acquire(request)

            self.assertEqual(first, second)
            self.assertEqual("PARTIAL", first["status"])
            self.assertEqual(False, first["availability"][0]["package_available"])
            self.assertEqual(False, first["availability"][0]["version_available"])
            self.assertEqual([], first["errors"])

    def test_source_keeps_content_digest_and_byte_length_separate_from_descriptor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            metadata = root / "candidate.json"
            raw = b'{"packages":[{"name":"apache2","versions":["1"]}]}'
            metadata.write_bytes(raw)
            result = PackageAcquirer(self._policy(root)).acquire(
                {"package_name": "apache2", "candidate_metadata_paths": [str(metadata)]}
            )
            source = next(item for item in result["sources"] if item["source"] == str(metadata))
            self.assertEqual(len(raw), source["size_bytes"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), source["content_sha256"])
            self.assertNotEqual(source["content_sha256"], source["descriptor_sha256"])


if __name__ == "__main__":
    unittest.main()
