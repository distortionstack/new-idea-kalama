import unittest

from standalone_evidence_collector.providers import ResourceLimitExceededError, ResourceLimits
from standalone_evidence_collector.providers.context import ResourceLedger


class ResourceLedgerAccountingTests(unittest.TestCase):
    def test_optional_output_accounting_is_bounded_and_reported(self):
        ledger = ResourceLedger(
            ResourceLimits(max_provider_timeout_seconds=5),
            additional_limits={"observations": 2, "serialized_output_bytes": 10},
            additional_usage={"observations": 1},
        )

        ledger.consume("observations")
        ledger.consume("serialized_output_bytes", 10)
        with self.assertRaises(ResourceLimitExceededError):
            ledger.consume("serialized_output_bytes")

        self.assertEqual(2, ledger.usage["observations"])
        self.assertEqual(10, ledger.usage["serialized_output_bytes"])
        self.assertEqual(("serialized_output_bytes",), ledger.exhausted_limits)
        with self.assertRaises(ResourceLimitExceededError):
            ledger.consume("observations")

    def test_additional_accounting_does_not_change_frozen_resource_usage_by_default(self):
        ledger = ResourceLedger(ResourceLimits(max_provider_timeout_seconds=5))

        self.assertEqual(
            {
                "candidates": 0,
                "candidate_expansions": 0,
                "network_requests": 0,
                "download_bytes": 0,
                "snapshot_bytes": 0,
            },
            dict(ledger.usage),
        )
        with self.assertRaises(ValueError):
            ledger.consume("observations")

    def test_additional_usage_requires_a_valid_matching_limit(self):
        limits = ResourceLimits(max_provider_timeout_seconds=5)
        with self.assertRaises(ValueError):
            ResourceLedger(limits, additional_usage={"observations": 1})
        with self.assertRaises(ValueError):
            ResourceLedger(limits, additional_limits={"candidates": 1})
        with self.assertRaises(ValueError):
            ResourceLedger(limits, additional_limits={"observations": 1}, additional_usage={"observations": 2})


if __name__ == "__main__":
    unittest.main()

