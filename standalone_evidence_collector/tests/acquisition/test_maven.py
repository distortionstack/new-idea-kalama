from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from standalone_evidence_collector.acquisition.maven import (
    MavenAcquisition,
    MavenAcquisitionError,
    MavenAcquisitionPolicy,
)


ROOT = Path(__file__).parents[3]
STRUTS_ROOTFS = ROOT / "didn't use" / "download" / "struts2-rootfs"
COMPONENT_ID = "00000000-0000-4000-8000-000000000304"


class MavenAcquisitionTests(unittest.TestCase):
    def component(self, **extra):
        value = {
            "component_ref": COMPONENT_ID,
            "group_id": "org.apache.struts",
            "artifact_id": "struts2-core",
            "version": "2.3.30",
            "declared_version": "2.3.30",
            "resolved_version": "2.3.30",
        }
        value.update(extra)
        return value

    def test_b03_local_pom_and_cache_are_acquired_without_network(self):
        result = MavenAcquisition().acquire(
            self.component(),
            rootfs_roots=STRUTS_ROOTFS,
            observed_at="2026-12-06T00:00:00Z",
        )

        self.assertEqual("COLLECTED", result.status)
        self.assertEqual(("2.3.30",), result.candidate_versions)
        self.assertEqual(2, len(result.artifact_records))
        self.assertEqual(0, result.resource_usage["network_requests"])
        self.assertTrue(any(item.get("pom") for item in result.artifact_records))
        jar = next(item for item in result.artifact_records if "artifact_bytes" in item)
        self.assertEqual(
            "sha256:" + hashlib.sha256(jar["artifact_bytes"]).hexdigest(),
            jar["digest"],
        )
        self.assertEqual("LOCAL_HASH_ONLY", jar["integrity"]["status"])
        self.assertEqual("NOT_CHECKED", jar["authenticity"]["status"])
        self.assertFalse(jar["executed"])
        self.assertTrue(result.to_metadata_inputs()["metadata_records"])
        self.assertTrue(result.to_artifact_inputs()["artifact_records"])

    def test_local_metadata_pom_and_artifact_records_are_provider_compatible(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            version_dir = root / "org" / "example" / "demo" / "1.0.0"
            version_dir.mkdir(parents=True)
            (root / "org" / "example" / "demo" / "maven-metadata.xml").write_text(
                "<metadata><versioning><latest>1.0.0</latest><release>1.0.0</release>"
                "<versions><version>1.0.0</version></versions></versioning></metadata>",
                encoding="utf-8",
            )
            pom = b"<project><groupId>org.example</groupId><artifactId>demo</artifactId><version>1.0.0</version></project>"
            jar = b"not-executable-jar-bytes"
            (version_dir / "demo-1.0.0.pom").write_bytes(pom)
            (version_dir / "demo-1.0.0.jar").write_bytes(jar)
            result = MavenAcquisition().acquire(
                self.component(
                    group_id="org.example",
                    artifact_id="demo",
                    version="1.0.0",
                    declared_version="1.0.0",
                    resolved_version="1.0.0",
                ),
                local_repository_roots=root,
                observed_at="2026-12-06T00:00:00Z",
            )

        self.assertEqual("COLLECTED", result.status)
        metadata = result.to_metadata_inputs()["metadata_records"][0]
        self.assertEqual(COMPONENT_ID, metadata["component_ref"])
        self.assertEqual("maven", metadata["repository"]["distribution"])
        self.assertTrue(metadata["candidate_availability"]["package_available"])
        self.assertEqual(2, len(result.to_artifact_inputs()["artifact_records"]))

    def test_http_requires_allowlist_and_explicit_network_policy(self):
        url = "http://127.0.0.1:38080/"
        blocked = MavenAcquisition().acquire(
            self.component(group_id="org.example", artifact_id="demo", version="1.0.0"),
            repository_urls=url,
            policy={"allow_network": True, "allowed_repository_hosts": ["not-localhost"]},
        )
        self.assertEqual("BLOCKED", blocked.status)
        self.assertEqual("ALLOWLIST_REJECTED", blocked.errors[0]["code"])

        disabled = MavenAcquisition().acquire(
            self.component(group_id="org.example", artifact_id="demo", version="1.0.0"),
            repository_urls=url,
            policy={"allowed_repository_hosts": ["127.0.0.1"]},
        )
        self.assertEqual("BLOCKED", disabled.status)
        self.assertEqual("NETWORK_DISABLED", disabled.errors[0]["code"])

    def test_artifact_bytes_require_explicit_download_and_are_bounded(self):
        def fake_http(_acquirer, url, run, *, max_bytes, method="GET", download):
            run.consume("network_requests")
            if method == "HEAD":
                return b""
            if url.endswith("maven-metadata.xml"):
                data = b"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>"
            elif url.endswith(".pom"):
                data = b"<project><groupId>org.example</groupId><artifactId>demo</artifactId><version>1.0.0</version></project>"
            else:
                data = b"0123456789"
            run.consume("snapshot_bytes", len(data))
            if download:
                run.consume("download_bytes", len(data), download=True)
            return data

        url = "https://repo.example.invalid/"
        with patch.object(MavenAcquisition, "_http_get", new=fake_http):
            result = MavenAcquisition().acquire(
                self.component(group_id="org.example", artifact_id="demo", version="1.0.0"),
                repository_urls=url,
                policy={"allow_network": True, "allowed_repository_hosts": ["repo.example.invalid"], "allow_download": False},
            )
            self.assertEqual(0, result.resource_usage["download_bytes"])
            self.assertFalse(any("artifact_bytes" in item for item in result.artifact_records))

            downloaded = MavenAcquisition().acquire(
                self.component(group_id="org.example", artifact_id="demo", version="1.0.0"),
                repository_urls=url,
                policy={
                    "allow_network": True,
                    "allowed_repository_hosts": ["repo.example.invalid"],
                    "allow_download": True,
                    "max_download_bytes": 10,
                },
            )
            self.assertEqual(10, downloaded.resource_usage["download_bytes"])
            self.assertTrue(any("artifact_bytes" in item for item in downloaded.artifact_records))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            version_dir = root / "org" / "example" / "demo" / "1.0.0"
            version_dir.mkdir(parents=True)
            (version_dir / "demo-1.0.0.pom").write_text("<project/>", encoding="utf-8")
            (version_dir / "demo-1.0.0.jar").write_bytes(b"0123456789")
            limited = MavenAcquisition().acquire(
                self.component(
                    group_id="org.example",
                    artifact_id="demo",
                    version="1.0.0",
                    declared_version="1.0.0",
                    resolved_version="1.0.0",
                ),
                local_repository_roots=root,
                policy={"max_artifact_bytes": 1},
            )
            self.assertEqual("PARTIAL", limited.status)
            self.assertTrue(any(item["code"] == "LIMIT_EXCEEDED" for item in limited.errors))

    def test_malformed_metadata_is_explicit_failure_and_not_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact_dir = root / "org" / "example" / "demo"
            artifact_dir.mkdir(parents=True)
            (artifact_dir / "maven-metadata.xml").write_text("<metadata>", encoding="utf-8")
            result = MavenAcquisition().acquire(
                self.component(group_id="org.example", artifact_id="demo", version="1.0.0"),
                local_repository_roots=root,
            )

        self.assertEqual("FAILED", result.status)
        self.assertFalse(result.metadata_records)
        self.assertTrue(any(item["code"] == "PARSE_FAILED" for item in result.errors))

    def test_limits_and_absent_source_preserve_bounded_unknown_states(self):
        absent = MavenAcquisition().acquire(
            self.component(group_id="org.absent", artifact_id="missing", version="1.0.0"),
            local_repository_roots=Path("/tmp/definitely-not-a-maven-repository"),
        )
        self.assertEqual("UNKNOWN", absent.status)
        self.assertEqual("SOURCE_UNAVAILABLE", absent.warnings[0]["code"])

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact_dir = root / "org" / "example" / "demo"
            artifact_dir.mkdir(parents=True)
            (artifact_dir / "maven-metadata.xml").write_text(
                "<metadata><versioning><versions><version>1.0.0</version>"
                "<version>1.1.0</version></versions></versioning></metadata>",
                encoding="utf-8",
            )
            limited = MavenAcquisition().acquire(
                self.component(group_id="org.example", artifact_id="demo", version="1.0.0"),
                local_repository_roots=root,
                policy={"max_versions": 1},
            )
            self.assertEqual("BLOCKED", limited.status)
            self.assertEqual("LIMIT_EXCEEDED", limited.errors[0]["code"])


if __name__ == "__main__":
    unittest.main()
