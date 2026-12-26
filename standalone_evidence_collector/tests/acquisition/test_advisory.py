from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from standalone_evidence_collector.acquisition.advisory import (
    AdvisoryAcquisitionError,
    AdvisoryAcquisitionPolicy,
    acquire_advisories,
)
from standalone_evidence_collector.providers import ProviderContext, ProviderWorkPackage, ResourceLimits, run_provider
from standalone_evidence_collector.providers.adapters.advisory_lookup import ADVISORY_LOOKUP_SPEC


OBSERVED_AT = "2026-12-06T00:00:01Z"


class _Response:
    def __init__(self, body: bytes, content_type: str = "application/json"):
        self.body = body
        self.offset = 0
        self.headers = {"Content-Type": content_type, "Content-Length": str(len(body))}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size=-1):
        if self.offset >= len(self.body):
            return b""
        size = len(self.body) if size < 0 else size
        result = self.body[self.offset : self.offset + size]
        self.offset += len(result)
        return result


class _Opener:
    def __init__(self, body: bytes):
        self.body = body
        self.requests = []

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        return _Response(self.body)


def _policy(root: Path | None = None, **changes):
    values = {
        "allowed_local_roots": (str(root),) if root else (),
        "allowed_http_hosts": ("advisories.example",),
        "max_bytes": 100_000,
        "max_records": 10,
        "max_network_requests": 1,
        "max_download_bytes": 100_000,
        "max_snapshot_bytes": 100_000,
        "timeout_seconds": 2,
    }
    values.update(changes)
    return AdvisoryAcquisitionPolicy(**values)


class AdvisoryAcquisitionTests(unittest.TestCase):
    def test_local_retrieval_preserves_lineage_and_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "osv.json"
            payload = {"vulns": [{"id": "CVE-TEST-1", "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}]}]}
            path.write_text(json.dumps(payload), encoding="utf-8")
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            result = acquire_advisories(
                vulnerability_references=("CVE-TEST-1",),
                local_files=(path,),
                policy=_policy(root),
                observed_at=OBSERVED_AT,
            )
        self.assertEqual("COLLECTED", result.status)
        self.assertEqual("2.0", result.advisories[0]["fixed_version"])
        self.assertEqual("file_path", result.sources[0]["source_locator"]["kind"])
        self.assertEqual(digest, result.sources[0]["content_sha256"])
        self.assertEqual("PASSED", result.sources[0]["verification"]["integrity"])
        self.assertEqual("UNKNOWN", result.sources[0]["verification"]["authenticity"])
        self.assertEqual("UNKNOWN", result.verification["applicability"])
        self.assertEqual([result.advisories[0]], result.to_provider_inputs()["advisories"])

    def test_provider_hand_off_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "advisory.json"
            path.write_text(json.dumps({"records": [{"id": "CVE-TEST-PROVIDER", "fixed_version": "9.0"}]}), encoding="utf-8")
            result = acquire_advisories(
                vulnerability_references=("CVE-TEST-PROVIDER",),
                local_files=(path,),
                policy=_policy(root),
                observed_at=OBSERVED_AT,
            )
        limits = ResourceLimits(max_candidates=10, max_candidate_expansions=10, max_snapshot_bytes=100_000, max_provider_timeout_seconds=2)
        work = ProviderWorkPackage(
            request_id="00000000-0000-4000-8000-000000000201",
            task_id="00000000-0000-4000-8000-000000000202",
            attempt_id="00000000-0000-4000-8000-000000000203",
            provider_id=ADVISORY_LOOKUP_SPEC.provider_id,
            inputs=result.to_provider_inputs(),
            requested_predicates=("vulnerability.id", "vulnerability.fixed_version"),
            limits=limits,
        )
        published = run_provider(
            ADVISORY_LOOKUP_SPEC,
            ProviderContext(object(), object(), allowed_operations=set(), limits=limits),
            work,
            attempt={"task_id": work.task_id, "attempt_id": work.attempt_id, "state": "COLLECTED", "fact_publication": "ACCEPTED"},
        )
        self.assertEqual("COLLECTED", published["status"])
        self.assertEqual({"vulnerability.id", "vulnerability.fixed_version"}, {item["predicate"] for item in published["output"]["observations"]})

    def test_allowlist_rejects_local_and_http_sources_without_network(self):
        with tempfile.TemporaryDirectory() as root_dir, tempfile.TemporaryDirectory() as outside_dir:
            outside = Path(outside_dir) / "a.json"
            outside.write_text('{"records":[{"id":"CVE-X"}]}', encoding="utf-8")
            local = acquire_advisories(local_files=(outside,), policy=_policy(Path(root_dir)), observed_at=OBSERVED_AT)
        self.assertEqual("BLOCKED", local.status)
        self.assertEqual("POLICY_BLOCKED", local.errors[0]["code"])

        opener = _Opener(b"{}")
        with patch("standalone_evidence_collector.acquisition.advisory.build_opener", return_value=opener):
            remote = acquire_advisories(http_endpoints=("https://unapproved.example/a.json",), policy=_policy(), observed_at=OBSERVED_AT)
        self.assertEqual("BLOCKED", remote.status)
        self.assertEqual([], opener.requests)

    def test_allowlisted_http_is_bounded_and_read_only(self):
        body = b'{"records":[{"id":"CVE-HTTP","fixed_version":"4.0"}]}'
        opener = _Opener(body)
        with patch("standalone_evidence_collector.acquisition.advisory.build_opener", return_value=opener):
            result = acquire_advisories(
                vulnerability_references=("CVE-HTTP",),
                http_endpoints=("https://advisories.example/a.json",),
                policy=_policy(max_download_bytes=len(body), max_snapshot_bytes=len(body)),
                observed_at=OBSERVED_AT,
            )
        self.assertEqual("COLLECTED", result.status)
        self.assertEqual(len(body), result.resource_usage["download_bytes"])
        self.assertEqual("uri", result.sources[0]["source_locator"]["kind"])
        self.assertEqual("GET", opener.requests[0][0].get_method())

    def test_malformed_and_conflicting_sources_are_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            malformed = root / "malformed.json"
            malformed.write_text("not-json", encoding="utf-8")
            unknown = acquire_advisories(local_files=(malformed,), policy=_policy(root), observed_at=OBSERVED_AT)
            first = root / "first.json"
            second = root / "second.json"
            first.write_text('{"records":[{"id":"CVE-C","fixed_version":"1.0"}]}', encoding="utf-8")
            second.write_text('{"records":[{"id":"CVE-C","fixed_version":"2.0"}]}', encoding="utf-8")
            conflict = acquire_advisories(vulnerability_references=("CVE-C",), local_files=(first, second), policy=_policy(root), observed_at=OBSERVED_AT)
        self.assertEqual("UNKNOWN", unknown.status)
        self.assertEqual("PARSE_FAILED", unknown.errors[0]["code"])
        self.assertEqual("PARTIAL", conflict.status)
        self.assertTrue(any(item["code"] == "CONFLICTING_EVIDENCE" for item in conflict.warnings))
        self.assertEqual({"1.0", "2.0"}, {item["fixed_version"] for item in conflict.advisories})
        self.assertEqual("UNKNOWN", conflict.verification["applicability"])

    def test_limits_are_enforced_and_truncation_is_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            many = root / "many.json"
            many.write_text('{"records":[{"id":"CVE-1"},{"id":"CVE-2"}]}', encoding="utf-8")
            result = acquire_advisories(local_files=(many,), policy=_policy(root, max_records=1), observed_at=OBSERVED_AT)
            large = root / "large.json"
            large.write_text('{"records":[{"id":"CVE-LARGE"}]}', encoding="utf-8")
            blocked = acquire_advisories(local_files=(large,), policy=_policy(root, max_bytes=1), observed_at=OBSERVED_AT)
        self.assertEqual("PARTIAL", result.status)
        self.assertEqual(1, len(result.advisories))
        self.assertTrue(result.sources[0]["truncated"])
        self.assertEqual("BLOCKED", blocked.status)
        self.assertEqual("POLICY_BLOCKED", blocked.errors[0]["code"])

    def test_invalid_policy_and_timestamp_are_rejected(self):
        with self.assertRaises(AdvisoryAcquisitionError):
            AdvisoryAcquisitionPolicy(allowed_http_hosts=("https://not-a-host",))
        with self.assertRaises(AdvisoryAcquisitionError):
            acquire_advisories(observed_at="not-a-timestamp")


if __name__ == "__main__":
    unittest.main()
