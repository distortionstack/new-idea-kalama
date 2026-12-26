import hashlib
import io
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from standalone_evidence_collector.acquisition.artifact import (
    ArtifactAcquisitionLimits,
    acquire_artifacts,
)
from standalone_evidence_collector.providers import ProviderContext, ProviderWorkPackage, ResourceLimits, run_provider
from standalone_evidence_collector.providers.adapters.artifact_inspection import ARTIFACT_INSPECTION_SPEC


IDS = {
    "request": "00000000-0000-4000-8000-000000000201",
    "task": "00000000-0000-4000-8000-000000000212",
    "attempt": "00000000-0000-4000-8000-000000000213",
    "source": "00000000-0000-4000-8000-000000000206",
    "acquisition": "00000000-0000-4000-8000-000000000207",
    "snapshot": "00000000-0000-4000-8000-000000000209",
    "content": "00000000-0000-4000-8000-000000000208",
    "evidence": "00000000-0000-4000-8000-000000000210",
}


def _limits(**changes):
    values = {
        "max_candidates": 8,
        "max_candidate_expansions": 32,
        "max_snapshot_bytes": 1_000_000,
        "max_download_bytes": 1_000_000,
        "max_network_requests": 2,
        "max_zip_entries": 32,
        "max_manifest_bytes": 64_000,
        "max_pom_bytes": 128_000,
        "timeout_seconds": 2,
    }
    values.update(changes)
    return ArtifactAcquisitionLimits(**values)


def _provenance(path="preserved/artifact"):
    return {
        "source_identity_id": IDS["source"],
        "acquisition_event_id": IDS["acquisition"],
        "snapshot_identity_id": IDS["snapshot"],
        "content_identity_id": IDS["content"],
        "locator": {"kind": "file_path", "value": path},
        "evidence_reference_ids": [IDS["evidence"]],
        "observed_at": "2026-12-06T00:00:01Z",
    }


def _jar_bytes(*, include_pom=True):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr(
            "META-INF/MANIFEST.MF",
            "Manifest-Version: 1.0\nImplementation-Title: struts2-core\n"
            "Implementation-Version: 2.3.32\nImplementation-Vendor-Id: org.apache.struts\n"
            "Build-Jdk-Spec: 8\n",
        )
        archive.writestr("META-INF/evil.py", b"raise RuntimeError('must not execute')")
        if include_pom:
            archive.writestr(
                "META-INF/maven/org.apache.struts/struts2-core/pom.xml",
                b"<project><groupId>org.apache.struts</groupId><artifactId>struts2-core</artifactId>"
                b"<version>2.3.32</version><properties><maven.compiler.target>8</maven.compiler.target>"
                b"</properties></project>",
            )
    return output.getvalue()


class ArtifactAcquisitionTests(unittest.TestCase):
    def test_b02_pom_and_b03_jar_are_discovered_and_provider_compatible(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            pom = root / "struts2-core-2.3.32.pom"
            pom.write_bytes(
                b"<project><groupId>org.apache.struts</groupId><artifactId>struts2-core</artifactId>"
                b"<version>2.3.32</version><properties><maven.compiler.release>8</maven.compiler.release>"
                b"</properties></project>"
            )
            jar = root / "struts2-core-2.3.32.jar"
            jar.write_bytes(_jar_bytes())
            result = acquire_artifacts(
                [
                    {"local_path": pom.name, "provenance": _provenance(pom.name)},
                    {
                        "local_path": jar.name,
                        "component": {"namespace": "org.apache.struts", "name": "struts2-core", "version": "2.3.32", "ecosystem": "maven"},
                        "provenance": _provenance(jar.name),
                    },
                ],
                local_roots=[root],
                limits=_limits(),
            )
        self.assertEqual("COLLECTED", result.status)
        self.assertEqual(2, len(result.records))
        jar_record = next(item for item in result.records if item["artifact_kind"] == "archive")
        self.assertEqual(hashlib.sha256(_jar_bytes()).hexdigest(), jar_record["local_sha256"])
        self.assertEqual(jar_record["local_sha256"], jar_record["content_sha256"])
        self.assertEqual([IDS["evidence"]], jar_record["evidence_reference_ids"])
        self.assertEqual(_provenance(jar.name), jar_record["provenance"])
        self.assertEqual("8", jar_record["java_compatibility"]["Build-Jdk-Spec"])
        self.assertEqual("8", jar_record["java_compatibility"]["maven.compiler.target"])
        self.assertEqual("UNKNOWN", jar_record["publisher_authenticity"]["status"])
        self.assertEqual("application/java-archive", jar_record["media_type"])
        package = ProviderWorkPackage(
            request_id=IDS["request"], task_id=IDS["task"], attempt_id=IDS["attempt"], provider_id="artifact-inspection",
            inputs={"artifacts": list(result.records)},
            requested_predicates=("artifact.digest", "artifact.media_type", "component.name", "component.namespace", "component.version"),
            limits=ResourceLimits(max_candidates=8, max_candidate_expansions=8, max_snapshot_bytes=1_000_000, max_provider_timeout_seconds=2),
            timeout_seconds=1,
        )
        provider_result = run_provider(
            ARTIFACT_INSPECTION_SPEC,
            ProviderContext(object(), object(), allowed_operations=set(), limits=package.limits),
            package,
            attempt={"task_id": IDS["task"], "attempt_id": IDS["attempt"], "state": "COLLECTED", "fact_publication": "ACCEPTED"},
        )
        self.assertEqual("COLLECTED", provider_result["status"])
        self.assertTrue(provider_result["output"]["observations"])

    def test_allowlisted_http_retrieval_is_bounded_and_read_only(self):
        payload = _jar_bytes()

        class Response:
            headers = {"Content-Length": str(len(payload))}

            def __init__(self):
                self.offset = 0

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, size=-1):
                end = len(payload) if size < 0 else min(len(payload), self.offset + size)
                value = payload[self.offset:end]
                self.offset = end
                return value

        class Opener:
            def open(self, request, timeout):
                self.request = request
                self.timeout = timeout
                return Response()

        url = "https://repo.example/struts2-core-2.3.32.jar"
        with patch("standalone_evidence_collector.acquisition.artifact.build_opener", return_value=Opener()):
            result = acquire_artifacts(
                [{"artifact_url": url, "provenance": _provenance("http://fixture/struts2-core.jar")}],
                allowed_http_hosts=["repo.example"],
                limits=_limits(max_network_requests=1, max_download_bytes=len(payload) + 1),
            )
        self.assertEqual("COLLECTED", result.status)
        self.assertEqual("http", result.records[0]["acquisition_source"])
        blocked = acquire_artifacts(
            [{"artifact_url": "https://not-allowlisted.invalid/a.jar"}],
            allowed_http_hosts=["repo.example"],
            limits=_limits(),
        )
        self.assertEqual("BLOCKED", blocked.status)
        self.assertEqual("SOURCE_NOT_ALLOWLISTED", blocked.errors[0]["code"])

    def test_traversal_oversize_and_candidate_limits_are_rejected(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "ok.jar").write_bytes(_jar_bytes())
            outside = root.parent / "outside.jar"
            outside.write_bytes(b"outside")
            try:
                traversal = acquire_artifacts([{"local_path": "../outside.jar"}], local_roots=[root], limits=_limits())
                self.assertEqual("BLOCKED", traversal.status)
                self.assertEqual("TRAVERSAL_REJECTED", traversal.errors[0]["code"])
                oversized = acquire_artifacts([{"local_path": "ok.jar"}], local_roots=[root], limits=_limits(max_snapshot_bytes=2))
                self.assertEqual("BLOCKED", oversized.status)
                self.assertEqual("ARTIFACT_TOO_LARGE", oversized.errors[0]["code"])
                too_many = acquire_artifacts(["ok.jar", "ok.jar"], local_roots=[root], limits=_limits(max_candidates=1))
                self.assertEqual("BLOCKED", too_many.status)
                self.assertEqual("CANDIDATE_LIMIT", too_many.errors[0]["code"])
                expansion = acquire_artifacts(discovery_patterns=["*.jar"], local_roots=[root], limits=_limits(max_candidate_expansions=0))
                self.assertEqual("BLOCKED", expansion.status)
                self.assertEqual("LIMIT_EXCEEDED", expansion.errors[0]["code"])
            finally:
                outside.unlink(missing_ok=True)

    def test_malformed_zip_and_pom_are_not_published(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "bad.jar").write_bytes(b"PK\x03\x04not-a-zip")
            (root / "bad.pom").write_bytes(b"<project><groupId>broken")
            result = acquire_artifacts(
                [{"local_path": "bad.jar"}, {"local_path": "bad.pom"}],
                local_roots=[root],
                limits=_limits(),
            )
        self.assertEqual("FAILED", result.status)
        self.assertEqual({"ZIP_INVALID", "POM_INVALID"}, {item["code"] for item in result.errors})
        self.assertEqual((), result.records)

    def test_digest_mismatch_and_unknown_signature_are_separate(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            artifact = root / "artifact.jar"
            raw = _jar_bytes()
            artifact.write_bytes(raw)
            mismatch = acquire_artifacts(
                [{"local_path": artifact.name, "expected_sha256": "0" * 64}],
                local_roots=[root],
                limits=_limits(),
            )
            self.assertEqual("FAILED", mismatch.status)
            self.assertEqual("CONTENT_MISMATCH", mismatch.errors[0]["code"])
            valid = acquire_artifacts(
                [{"local_path": artifact.name, "signature": "publisher-signature", "provenance": _provenance(artifact.name)}],
                local_roots=[root],
                limits=_limits(),
            )
        self.assertEqual("COLLECTED", valid.status)
        record = valid.records[0]
        self.assertEqual("VERIFIED", record["integrity"]["status"])
        self.assertEqual("UNKNOWN", record["publisher_authenticity"]["status"])
        self.assertEqual("NOT_PERFORMED", record["publisher_authenticity"]["verification"])
        self.assertEqual("publisher-signature", record["signature"])
        self.assertTrue(any(item["code"] == "PUBLISHER_AUTHENTICITY_UNKNOWN" for item in valid.gaps))

    def test_safe_xml_and_archive_metadata_do_not_execute_content(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            artifact = root / "safe.jar"
            artifact.write_bytes(_jar_bytes())
            result = acquire_artifacts([{"local_path": artifact.name}], local_roots=[root], limits=_limits())
        self.assertEqual("COLLECTED", result.status)
        names = {entry["name"] for entry in result.records[0]["archive_entries"]}
        self.assertIn("META-INF/evil.py", names)
        self.assertNotIn("executed", result.records[0])


if __name__ == "__main__":
    unittest.main()
