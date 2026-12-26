import unittest

from standalone_evidence_collector.providers import (
    ProviderContext,
    ProviderWorkPackage,
    ResourceLimitExceededError,
    ResourceLimits,
    run_provider,
)
from standalone_evidence_collector.providers.adapters.advisory_lookup import (
    ADVISORY_LOOKUP_PROVIDER_ID,
    ADVISORY_LOOKUP_PROVIDER_VERSION,
    ADVISORY_LOOKUP_SPEC,
    AdvisoryLookupInputError,
)


REQUEST_ID = "00000000-0000-4000-8000-000000000201"
TASK_ID = "00000000-0000-4000-8000-000000000202"
ATTEMPT_ID = "00000000-0000-4000-8000-000000000203"
SOURCE_ID = "00000000-0000-4000-8000-000000000204"
ACQUISITION_ID = "00000000-0000-4000-8000-000000000205"
SNAPSHOT_ID = "00000000-0000-4000-8000-000000000206"
CONTENT_ID = "00000000-0000-4000-8000-000000000207"
EVIDENCE_ID = "00000000-0000-4000-8000-000000000208"


class EmptyStorage:
    pass


class UnboundedRecords:
    def __deepcopy__(self, memo):
        return self

    def __iter__(self):
        raise AssertionError("unbounded advisory records must not be iterated")


def provenance(locator="advisory/B01"):
    return {
        "source_identity_id": SOURCE_ID,
        "acquisition_event_id": ACQUISITION_ID,
        "snapshot_identity_id": SNAPSHOT_ID,
        "content_identity_id": CONTENT_ID,
        "locator": {"kind": "provider_record", "value": locator},
    }


def package(*, records=(), references=(), predicates=None, limits=None, **inputs):
    limits = limits or ResourceLimits(
        max_candidates=3,
        max_candidate_expansions=3,
        max_snapshot_bytes=100_000,
        max_provider_timeout_seconds=1,
    )
    inputs = {
        "advisories": records,
        "vulnerability_references": references,
        "provenance": provenance(),
        "evidence_reference_ids": [EVIDENCE_ID],
        "observed_at": "2026-12-06T00:00:01Z",
        **inputs,
    }
    return ProviderWorkPackage(
        request_id=REQUEST_ID,
        task_id=TASK_ID,
        attempt_id=ATTEMPT_ID,
        provider_id=ADVISORY_LOOKUP_PROVIDER_ID,
        inputs=inputs,
        requested_predicates=tuple(predicates or ("vulnerability.id",)),
        allowed_operations=frozenset(),
        limits=limits,
        timeout_seconds=1,
    )


def attempt():
    return {"attempt_id": ATTEMPT_ID, "task_id": TASK_ID, "state": "COLLECTED", "fact_publication": "ACCEPTED"}


def context(limits=None):
    return ProviderContext(
        object(),
        EmptyStorage(),
        allowed_operations=set(),
        limits=limits or ResourceLimits(
            max_candidates=3,
            max_candidate_expansions=3,
            max_snapshot_bytes=100_000,
            max_provider_timeout_seconds=1,
        ),
    )


class AdvisoryLookupProviderTests(unittest.TestCase):
    def test_spec_is_bounded_read_only_and_versioned(self):
        self.assertEqual("0.1.0", ADVISORY_LOOKUP_PROVIDER_VERSION)
        self.assertEqual("registry", ADVISORY_LOOKUP_SPEC.provider_kind)
        self.assertEqual(frozenset(), ADVISORY_LOOKUP_SPEC.allowed_operations)
        self.assertEqual("advisory-lookup", ADVISORY_LOOKUP_SPEC.provider_id)

    def test_preserved_b01_b03_references_are_imported_without_fabricated_claims(self):
        references = ("B01", "B02", "B03")
        records = [{"vulnerability_id": item, "provenance": provenance(f"advisory/{item}")} for item in references]
        result = run_provider(
            ADVISORY_LOOKUP_SPEC,
            context(),
            package(records=records, references=references),
            attempt=attempt(),
        )
        self.assertEqual("COLLECTED", result["status"])
        self.assertEqual(set(references), {item["value"]["value"] for item in result["output"]["observations"]})
        self.assertTrue(all(item["status"] == "OBSERVED" for item in result["output"]["observations"]))
        self.assertEqual("UNKNOWN", result["collection_metadata"]["applicability_status"])

    def test_affected_and_fixed_are_source_claims_not_verified_applicability(self):
        record = {
            "vulnerability_id": "B01",
            "affected_range": "supplied-range",
            "fixed_version": "supplied-fixed-version",
            "provenance": provenance("advisory/B01/claims"),
        }
        result = run_provider(
            ADVISORY_LOOKUP_SPEC,
            context(),
            package(
                records=[record],
                predicates=("vulnerability.id", "vulnerability.affected_range", "vulnerability.fixed_version"),
            ),
            attempt=attempt(),
        )
        self.assertEqual("COLLECTED", result["status"])
        self.assertEqual({"vulnerability.id", "vulnerability.affected_range", "vulnerability.fixed_version"}, {item["predicate"] for item in result["output"]["observations"]})
        self.assertTrue(all("applicability=UNKNOWN" in item["notes"] for item in result["output"]["observations"]))
        self.assertEqual("UNKNOWN", result["collection_metadata"]["applicability_status"])

    def test_missing_reference_is_unknown_not_negative_evidence(self):
        result = run_provider(
            ADVISORY_LOOKUP_SPEC,
            context(),
            package(
                records=[{"vulnerability_id": "B01", "provenance": provenance("advisory/B01")}],
                references=("B01", "B02"),
            ),
            attempt=attempt(),
        )
        self.assertEqual("PARTIAL", result["status"])
        self.assertEqual(["B01"], [item["value"]["value"] for item in result["output"]["observations"]])
        self.assertIn("no supplied advisory record for B02; absence is not negative evidence", {item["message"] for item in result["warnings"]})
        self.assertEqual(["B02"], result["collection_metadata"]["unresolved_vulnerability_references"])

    def test_missing_claims_are_unknown_and_not_emitted_as_empty_values(self):
        result = run_provider(
            ADVISORY_LOOKUP_SPEC,
            context(),
            package(
                records=[{"vulnerability_id": "B01", "provenance": provenance("advisory/B01")}],
                predicates=("vulnerability.id", "vulnerability.affected_range", "vulnerability.fixed_version", "collection.freshness"),
            ),
            attempt=attempt(),
        )
        self.assertEqual("PARTIAL", result["status"])
        self.assertEqual({"vulnerability.id", "collection.freshness"}, {item["predicate"] for item in result["output"]["observations"]})
        freshness = next(item for item in result["output"]["observations"] if item["predicate"] == "collection.freshness")
        self.assertEqual("UNKNOWN", freshness["status"])
        self.assertEqual("UNKNOWN", freshness["value"]["value"])
        self.assertNotIn("", {item["value"]["value"] for item in result["output"]["observations"]})

    def test_explicit_source_provenance_and_evidence_are_required(self):
        record = {"vulnerability_id": "B01"}
        with self.assertRaises(AdvisoryLookupInputError):
            ADVISORY_LOOKUP_SPEC.provider.collect(
                context(), package(records=[record], provenance=None, evidence_reference_ids=None)
            )

        bad = {"vulnerability_id": "B01", "provenance": {**provenance(), "source_identity_id": None}}
        with self.assertRaises(AdvisoryLookupInputError):
            ADVISORY_LOOKUP_SPEC.provider.collect(context(), package(records=[bad]))

    def test_task_attempt_linkage_and_unknown_predicates_are_rejected(self):
        bad_linkage = {"vulnerability_id": "B01", "task_id": REQUEST_ID, "provenance": provenance()}
        with self.assertRaises(AdvisoryLookupInputError):
            ADVISORY_LOOKUP_SPEC.provider.collect(context(), package(records=[bad_linkage]))

        with self.assertRaises(AdvisoryLookupInputError):
            ADVISORY_LOOKUP_SPEC.provider.collect(
                context(), package(records=[], predicates=("target.image.digest",))
            )

    def test_network_usage_is_rejected_and_record_limit_is_checked_before_iteration(self):
        with self.assertRaises(ResourceLimitExceededError):
            ADVISORY_LOOKUP_SPEC.provider.collect(
                context(), package(records=[], resource_usage={"network_requests": 1})
            )

        limited = ResourceLimits(max_candidates=1, max_provider_timeout_seconds=1)
        with self.assertRaises(AdvisoryLookupInputError):
            ADVISORY_LOOKUP_SPEC.provider.collect(
                context(limited),
                package(records=UnboundedRecords(), limits=limited),
            )

    def test_candidate_expansion_and_snapshot_limits_are_enforced_before_collection(self):
        record = {"vulnerability_id": "B01", "provenance": provenance("advisory/B01")}
        expansion_limited = ResourceLimits(
            max_candidates=3,
            max_candidate_expansions=0,
            max_snapshot_bytes=100_000,
            max_provider_timeout_seconds=1,
        )
        with self.assertRaises(ResourceLimitExceededError):
            ADVISORY_LOOKUP_SPEC.provider.collect(
                context(expansion_limited), package(records=[record], limits=expansion_limited)
            )

        snapshot_limited = ResourceLimits(
            max_candidates=3,
            max_candidate_expansions=3,
            max_snapshot_bytes=1,
            max_provider_timeout_seconds=1,
        )
        with self.assertRaises(ResourceLimitExceededError):
            ADVISORY_LOOKUP_SPEC.provider.collect(
                context(snapshot_limited), package(records=[record], limits=snapshot_limited)
            )

    def test_result_is_deterministic_and_preserves_provider_linkage(self):
        work = package(
            records=[
                {
                    "vulnerability_id": "B01",
                    "affected_range": "supplied-range",
                    "provenance": provenance("advisory/B01"),
                }
            ],
            predicates=("vulnerability.id", "vulnerability.affected_range"),
        )
        first = run_provider(ADVISORY_LOOKUP_SPEC, context(), work, attempt=attempt())
        second = run_provider(ADVISORY_LOOKUP_SPEC, context(), work, attempt=attempt())
        self.assertEqual(first, second)
        self.assertEqual(TASK_ID, first["task_id"])
        self.assertEqual(ATTEMPT_ID, first["attempt_id"])
        self.assertEqual(SNAPSHOT_ID, first["raw_snapshot_ids"][0])


if __name__ == "__main__":
    unittest.main()
