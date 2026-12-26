import copy
import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from standalone_evidence_collector.bundle import (
    BundleAssemblyError,
    EvidenceBundleAssembler,
    evidence_groups,
    evaluate_prerequisites,
)
from standalone_evidence_collector.serialization import serialize_bundle
from standalone_evidence_collector.validation import validate_bundle


ROOT = Path(__file__).parents[2]
FIXTURE = ROOT / "fixtures" / "valid" / "complete_partial_bundle.json"


def load_fixture():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def assemble(data):
    return EvidenceBundleAssembler().assemble(
        data["request"],
        data["provider_results"],
        data["identities"],
        data["tasks"],
        data["attempts"],
        sources=data["sources"],
        acquisitions=data["acquisitions"],
        contents=data["contents"],
        snapshots=data["snapshots"],
        evidence_references=data["evidence_references"],
        errors=data.get("errors", ()),
        warnings=data.get("warnings", ()),
        created_at=data["created_at"],
        bundle_id=data["bundle_id"],
    )


class BundleTests(unittest.TestCase):
    def test_complete_and_partial_publication(self):
        data = load_fixture()
        data["provider_results"][0]["output"] = {
            "output_type": "fact_registry",
            "registry": data["fact_registry"],
        }
        bundle = assemble(data)
        self.assertEqual("PARTIAL", bundle["collection_status"])
        self.assertEqual(1, len(bundle["fact_registry"]["facts"]))
        self.assertEqual("ACCEPTED", bundle["attempts"][0]["fact_publication"])

        complete = copy.deepcopy(data)
        complete["tasks"][0]["state"] = "COLLECTED"
        complete["attempts"][0]["state"] = "COLLECTED"
        self.assertEqual("COLLECTED", assemble(complete)["collection_status"])

    def test_exhausted_budget_does_not_publish_a_collected_status(self):
        data = load_fixture()
        data["provider_results"][0]["output"] = {
            "output_type": "fact_registry", "registry": data["fact_registry"],
        }
        data["tasks"][0]["state"] = "COLLECTED"
        data["attempts"][0]["state"] = "COLLECTED"
        data["request"]["limits"]["exhausted_limits"] = ["snapshot_bytes"]
        bundle = assemble(data)
        self.assertEqual("PARTIAL", bundle["collection_status"])
        self.assertTrue(validate_bundle(bundle).valid)

    def test_exhausted_budget_with_no_publishable_evidence_stays_failed(self):
        data = load_fixture()
        data["tasks"][0]["state"] = "FAILED"
        data["attempts"][0].update({"state": "FAILED", "fact_publication": "REJECTED", "published": False})
        data["provider_results"][0]["status"] = "FAILED"
        data["request"]["limits"]["exhausted_limits"] = ["snapshot_bytes"]
        bundle = assemble(data)
        self.assertEqual("FAILED", bundle["collection_status"])
        self.assertTrue(validate_bundle(bundle).valid)

    def test_invalid_timeout_and_superseded_attempts_are_not_published(self):
        data = load_fixture()
        accepted = data["attempts"][0]
        result = data["provider_results"][0]
        fact = data["fact_registry"]["facts"][0]
        result["output"] = {"output_type": "fact_registry", "registry": data["fact_registry"]}
        data["tasks"].append(copy.deepcopy(data["tasks"][0]))
        data["tasks"][1]["task_id"] = "00000000-0000-4000-8000-000000000021"
        data["tasks"][1]["attempt_ids"] = ["00000000-0000-4000-8000-000000000022"]
        for number, state, publication in ((22, "TIMEOUT", "REJECTED"), (23, "SUPERSEDED", "SUPERSEDED"), (24, "FAILED", "REJECTED")):
            attempt = copy.deepcopy(accepted)
            attempt.update({
                "attempt_id": f"00000000-0000-4000-8000-0000000000{number}",
                "task_id": data["tasks"][1]["task_id"],
                "ordinal": number,
                "state": state,
                "fact_publication": publication,
                "published": False,
            })
            data["attempts"].append(attempt)
        rejected_results = []
        for attempt in data["attempts"][1:]:
            item = copy.deepcopy(result)
            item["attempt_id"] = attempt["attempt_id"]
            item["task_id"] = attempt["task_id"]
            item["provider_result_id"] = f"00000000-0000-4000-8000-0000000000{30 + len(rejected_results)}"
            attempt["provider_result_id"] = item["provider_result_id"]
            item["status"] = attempt["state"]
            item["output"] = {"output_type": "fact_registry", "registry": {"facts": [dict(fact, origin_attempt_id=attempt["attempt_id"])], "relations": []}}
            rejected_results.append(item)
        data["provider_results"].extend(rejected_results)
        bundle = assemble(data)
        self.assertEqual(1, len(bundle["fact_registry"]["facts"]))
        self.assertEqual({accepted["attempt_id"]}, {item["origin_attempt_id"] for item in bundle["fact_registry"]["facts"]})
        self.assertEqual(4, len(bundle["attempts"]))

    def test_failure_only_and_timeout_only_bundles_are_failed(self):
        for state in ("FAILED", "TIMEOUT"):
            with self.subTest(state=state):
                data = load_fixture()
                data["tasks"][0]["state"] = state
                data["attempts"][0].update({"state": state, "fact_publication": "REJECTED", "published": False})
                data["provider_results"][0]["status"] = state
                bundle = assemble(data)
                self.assertEqual("FAILED", bundle["collection_status"])
                self.assertEqual([], bundle["fact_registry"]["facts"])

    def test_non_success_provider_result_cannot_publish_an_accepted_attempt(self):
        data = load_fixture()
        data["tasks"][0]["state"] = "COLLECTED"
        result = data["provider_results"][0]
        result["output"] = {"output_type": "fact_registry", "registry": data["fact_registry"]}
        result["status"] = "PENDING"
        bundle = assemble(data)
        self.assertEqual("FAILED", bundle["collection_status"])
        self.assertEqual([], bundle["fact_registry"]["facts"])

    def test_collected_empty_observation_batch_is_not_a_successful_bundle(self):
        data = load_fixture()
        data["tasks"][0]["state"] = "COLLECTED"
        data["attempts"][0]["state"] = "COLLECTED"
        data["provider_results"][0].update({
            "status": "COLLECTED",
            "output": {"output_type": "observation_batch", "observations": []},
        })
        bundle = assemble(data)
        self.assertEqual("FAILED", bundle["collection_status"])
        self.assertEqual([], bundle["observations"])

    def test_collected_empty_fact_registry_is_not_a_successful_bundle(self):
        data = load_fixture()
        data["tasks"][0]["state"] = "COLLECTED"
        data["attempts"][0]["state"] = "COLLECTED"
        data["provider_results"][0].update({
            "status": "COLLECTED",
            "output": {
                "output_type": "fact_registry",
                "registry": {"facts": [], "relations": []},
            },
        })
        bundle = assemble(data)
        self.assertEqual("FAILED", bundle["collection_status"])
        self.assertEqual([], bundle["fact_registry"]["facts"])

    def test_history_and_identity_batch_are_retained_separately(self):
        data = load_fixture()
        original = copy.deepcopy(data["identities"])
        data["provider_results"][0]["output"] = {
            "output_type": "identity_batch",
            "identities": {"subjects": [], "candidates": [], "resources": []},
        }
        bundle = assemble(data)
        self.assertEqual("PARTIAL", bundle["collection_status"])
        self.assertEqual(original, bundle["identities"])
        self.assertEqual(data["tasks"], bundle["tasks"])
        self.assertEqual(data["attempts"], bundle["attempts"])

    def test_digest_is_stable_and_covers_non_digest_fields(self):
        first = load_fixture()
        second = load_fixture()
        second["provider_results"] = list(reversed(second["provider_results"]))
        second["identities"]["subjects"] = list(reversed(second["identities"]["subjects"]))
        one = assemble(first)
        two = assemble(second)
        self.assertEqual(serialize_bundle(one), serialize_bundle(two))
        changed = copy.deepcopy(one)
        changed["warnings"].append({"warning_id": "00000000-0000-4000-8000-000000000099", "code": "UNKNOWN_VALUE", "message": "x", "occurred_at": "2026-12-06T00:00:00Z"})
        self.assertNotEqual(one["bundle_digest"], assemble(changed)["bundle_digest"])
        self.assertTrue(one["canonical_digest_spec"]["bundle_digest_excluded"])

    def test_source_acquisition_snapshot_content_linkage_and_groups(self):
        bundle = assemble(load_fixture())
        self.assertTrue(validate_bundle(bundle).valid)
        group = evidence_groups(bundle)
        self.assertEqual(1, len(group))
        self.assertEqual(bundle["evidence_references"][0]["snapshot_identity_id"], group[0]["snapshot_identity_id"])
        self.assertEqual(bundle["evidence_references"][0]["content_identity_id"], group[0]["content_identity_id"])

    def test_partial_facts_satisfy_prerequisites_independently(self):
        data = load_fixture()
        fact = copy.deepcopy(data["fact_registry"]["facts"][0])
        data["provider_results"][0]["output"] = {"output_type": "fact_registry", "registry": {"predicate_registry": data["fact_registry"]["predicate_registry"], "facts": [fact], "relations": []}}
        bundle = assemble(data)
        prerequisite = {
            "kind": "predicate",
            "predicate": "component.version",
            "operator": "equals",
            "expected": {"value_type": "version", "value": "3.1.4"},
        }
        self.assertEqual("SATISFIED", evaluate_prerequisites(bundle, [prerequisite])[0].status)
        self.assertEqual("UNSATISFIED", evaluate_prerequisites(bundle, [{**prerequisite, "predicate": "component.name"}])[0].status)

    def test_output_is_frozen_v1_schema_valid(self):
        schemas = {}
        for path in (ROOT / "contracts" / "v1").glob("*.schema.json"):
            schema = json.loads(path.read_text(encoding="utf-8"))
            schemas[schema["$id"]] = schema
        registry = Registry().with_resources([(uri, Resource.from_contents(schema)) for uri, schema in schemas.items()])
        validator = Draft202012Validator(
            schemas["urn:kalama:standalone-evidence-collector:contracts:v1:evidence-bundle"],
            registry=registry,
            format_checker=FormatChecker(),
        )
        self.assertEqual([], list(validator.iter_errors(assemble(load_fixture()))))

    def test_rejects_invalid_bundle_id_instead_of_relaxing_contract(self):
        data = load_fixture()
        with self.assertRaises(BundleAssemblyError):
            assemble({**data, "bundle_id": "provider-owned-id"})


if __name__ == "__main__":
    unittest.main()
