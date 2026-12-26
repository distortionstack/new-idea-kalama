import unittest
from uuid import UUID

from standalone_evidence_collector.identity import IdentityRegistry
from standalone_evidence_collector.providers import ProviderContext, ProviderWorkPackage, ResourceLimits, run_provider
from standalone_evidence_collector.providers.adapters.package_context import (
    PACKAGE_CONTEXT_SPEC,
    PackageContextValidationError,
)


REQUEST_ID = "00000000-0000-4000-8000-000000000001"
TASK_ID = "00000000-0000-4000-8000-000000000012"
ATTEMPT_ID = "00000000-0000-4000-8000-000000000013"
SOURCE_ID = "00000000-0000-4000-8000-000000000006"
ACQUISITION_ID = "00000000-0000-4000-8000-000000000007"
SNAPSHOT_ID = "00000000-0000-4000-8000-000000000009"
CONTENT_ID = "00000000-0000-4000-8000-000000000008"
EVIDENCE_ID = "00000000-0000-4000-8000-000000000010"


class PackageContextProviderTests(unittest.TestCase):
    def test_provider_spec_allows_ten_second_resource_timeout(self):
        self.assertEqual(10, PACKAGE_CONTEXT_SPEC.timeout_seconds)

    def setUp(self):
        self.registry = IdentityRegistry()
        self.component = self.registry.register_subject(
            "component", {"purl": "pkg:apk/alpine/openssl@3.1.4"}, display_name="openssl"
        )
        self.candidate = self.registry.register_candidate(
            "package",
            "openssl",
            identity={"purl": "pkg:apk/alpine/openssl@3.1.4"},
            name="openssl",
            version="3.1.4",
            purl="pkg:apk/alpine/openssl@3.1.4",
        )
        self.resource = self.registry.register_resource(
            "file", {"kind": "file_path", "value": "/lib/apk/db/installed"}, candidate_id=self.candidate["candidate_id"]
        )
        self.provenance = {
            "source_identity_id": SOURCE_ID,
            "acquisition_event_id": ACQUISITION_ID,
            "snapshot_identity_id": SNAPSHOT_ID,
            "content_identity_id": CONTENT_ID,
            "locator": {"kind": "file_path", "value": "/lib/apk/db/installed"},
        }

    def _work_package(self, evidence, predicates=("package.installed_version", "package.manager", "package.repository"), max_candidates=10):
        return ProviderWorkPackage(
            request_id=REQUEST_ID,
            task_id=TASK_ID,
            attempt_id=ATTEMPT_ID,
            provider_id="package-context",
            inputs={
                "component_ref": self.component["subject_id"],
                "candidate_ref": self.candidate["candidate_id"],
                "resource_ref": self.resource["resource_id"],
                "package_evidence": evidence,
            },
            requested_predicates=predicates,
            allowed_operations=PACKAGE_CONTEXT_SPEC.allowed_operations,
            limits=ResourceLimits(max_candidates=max_candidates, max_provider_timeout_seconds=5),
            timeout_seconds=1,
        )

    def _context(self):
        return ProviderContext(
            self.registry,
            object(),
            allowed_operations=PACKAGE_CONTEXT_SPEC.allowed_operations,
            limits=ResourceLimits(max_candidates=10, max_provider_timeout_seconds=5),
        )

    def _attempt(self):
        return {
            "attempt_id": ATTEMPT_ID,
            "task_id": TASK_ID,
            "state": "COLLECTED",
            "fact_publication": "ACCEPTED",
        }

    def _apk_evidence(self):
        return {
            "manager": "apk",
            "repository": "https://dl-cdn.alpinelinux.org/alpine/v3.19/main",
            "records": [{"P": "openssl", "V": "3.1.4"}],
            "provenance": self.provenance,
            "evidence_reference_ids": [EVIDENCE_ID],
            "observed_at": "2026-12-06T00:00:01Z",
        }

    def test_apk_record_maps_typed_observations_and_existing_identity_linkage(self):
        result = run_provider(
            PACKAGE_CONTEXT_SPEC,
            self._context(),
            self._work_package(self._apk_evidence()),
            attempt=self._attempt(),
        )
        observations = result["output"]["observations"]
        self.assertEqual(
            ["package.installed_version", "package.manager", "package.repository"],
            [item["predicate"] for item in observations],
        )
        self.assertEqual({self.component["subject_id"]}, {item["subject_ref"] for item in observations})
        self.assertEqual({"version", "string"}, {item["value"]["value_type"] for item in observations})
        self.assertTrue(all(item["origin_attempt_id"] == ATTEMPT_ID for item in observations))
        self.assertEqual([SNAPSHOT_ID], result["raw_snapshot_ids"])

    def test_dpkg_style_record_is_normalized_without_inventing_repository(self):
        evidence = {
            "records": [{"Package": "openssl", "Version": "3.0.11-1~deb12u2"}],
            "format": "dpkg",
            "provenance": dict(self.provenance, locator={"kind": "json_pointer", "value": "/Package"}),
            "evidence_reference_ids": [EVIDENCE_ID],
            "observed_at": "2026-12-06T00:00:01Z",
        }
        result = PACKAGE_CONTEXT_SPEC.provider.collect(
            self._context(), self._work_package(evidence, ("package.installed_version", "package.manager"))
        ).to_record()
        self.assertEqual("3.0.11-1~deb12u2", result["output"]["observations"][0]["value"]["value"])
        self.assertEqual("dpkg", result["output"]["observations"][1]["value"]["value"])
        self.assertEqual([], result["warnings"])

    def test_partial_context_is_published_with_explicit_warning(self):
        evidence = self._apk_evidence()
        evidence.pop("repository")
        result = PACKAGE_CONTEXT_SPEC.provider.collect(
            self._context(), self._work_package(evidence)
        ).to_record()
        self.assertEqual("PARTIAL", result["status"])
        self.assertEqual(["PARTIAL_RESULT"], [item["code"] for item in result["warnings"]])
        self.assertEqual(2, len(result["output"]["observations"]))

    def test_identifiers_are_deterministic_and_uuid_v4_shaped(self):
        first = PACKAGE_CONTEXT_SPEC.provider.collect(self._context(), self._work_package(self._apk_evidence())).to_record()
        second = PACKAGE_CONTEXT_SPEC.provider.collect(self._context(), self._work_package(self._apk_evidence())).to_record()
        self.assertEqual(first, second)
        identifiers = [first["provider_result_id"], *first["warnings"]]
        identifiers.extend(item["observation_id"] for item in first["output"]["observations"])
        for item in identifiers:
            value = item if isinstance(item, str) else item["warning_id"]
            parsed = UUID(value)
            self.assertEqual(4, parsed.version)
            self.assertEqual("specified in RFC 4122", parsed.variant)

    def test_record_sequence_is_bounded_before_iteration(self):
        evidence = self._apk_evidence()
        evidence["records"] = [{"P": "openssl", "V": "3.1.4"}, {"P": "openssl", "V": "3.1.4"}]
        with self.assertRaises(PackageContextValidationError):
            PACKAGE_CONTEXT_SPEC.provider.collect(self._context(), self._work_package(evidence, max_candidates=1))

        class UnboundedRecords:
            def __deepcopy__(self, memo):
                return self

            def __iter__(self):
                raise AssertionError("unbounded record sequence was iterated")

        evidence = self._apk_evidence()
        evidence["records"] = UnboundedRecords()
        with self.assertRaises(PackageContextValidationError):
            PACKAGE_CONTEXT_SPEC.provider.collect(self._context(), self._work_package(evidence))

    def test_missing_component_identity_and_invalid_linkage_are_rejected(self):
        package = self._work_package(self._apk_evidence())
        inputs = dict(package.inputs)
        inputs.pop("component_ref")
        with self.assertRaises(PackageContextValidationError):
            PACKAGE_CONTEXT_SPEC.provider.collect(self._context(), ProviderWorkPackage(
                request_id=package.request_id, task_id=package.task_id, attempt_id=package.attempt_id,
                provider_id=package.provider_id, inputs=inputs, requested_predicates=package.requested_predicates,
                allowed_operations=package.allowed_operations, limits=package.limits, timeout_seconds=package.timeout_seconds,
            ))
        inputs = dict(package.inputs)
        inputs["resource_ref"] = self.registry.register_resource(
            "file", {"kind": "file_path", "value": "/tmp/foreign"}, candidate_id=self.registry.register_candidate(
                "package", "curl", identity={"purl": "pkg:apk/alpine/curl@8.5.0"}
            )["candidate_id"]
        )["resource_id"]
        with self.assertRaises(PackageContextValidationError):
            PACKAGE_CONTEXT_SPEC.provider.collect(self._context(), ProviderWorkPackage(
                request_id=package.request_id, task_id=package.task_id, attempt_id=package.attempt_id,
                provider_id=package.provider_id, inputs=inputs, requested_predicates=package.requested_predicates,
                allowed_operations=package.allowed_operations, limits=package.limits, timeout_seconds=package.timeout_seconds,
            ))

    def test_unsupported_predicate_contradictory_version_and_bad_provenance_are_rejected(self):
        with self.assertRaises(PackageContextValidationError):
            PACKAGE_CONTEXT_SPEC.provider.collect(self._context(), self._work_package(self._apk_evidence(), ("component.name",)))
        evidence = self._apk_evidence()
        evidence["records"] = [{"P": "openssl", "V": "3.1.4"}, {"P": "openssl", "V": "3.1.5"}]
        with self.assertRaises(PackageContextValidationError):
            PACKAGE_CONTEXT_SPEC.provider.collect(self._context(), self._work_package(evidence))

        evidence = self._apk_evidence()
        evidence["origin_attempt_id"] = "00000000-0000-4000-8000-000000000017"
        with self.assertRaises(PackageContextValidationError):
            PACKAGE_CONTEXT_SPEC.provider.collect(self._context(), self._work_package(evidence))

        evidence = self._apk_evidence()
        evidence["provenance"] = dict(self.provenance, locator={"kind": "line_range", "value": "record", "start": 3})
        with self.assertRaises(PackageContextValidationError):
            PACKAGE_CONTEXT_SPEC.provider.collect(self._context(), self._work_package(evidence))


if __name__ == "__main__":
    unittest.main()
