import hashlib
import json
import re
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

ROOT = Path(__file__).parents[1]
FIXTURES = ROOT / "fixtures"
CONTRACTS = ROOT / "contracts" / "v1"
UUID_V4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_IDS = [f"V{i:02d}" for i in range(1, 21)] + [f"T{i:02d}" for i in range(1, 21)]


def load_json(name):
    with (FIXTURES / name).open(encoding="utf-8") as stream:
        return json.load(stream)


def validator_for(name):
    schemas = {}
    for path in CONTRACTS.glob("*.schema.json"):
        schema = load_json_contract(path)
        schemas[schema["$id"]] = schema
    registry = Registry().with_resources([(uri, Resource.from_contents(schema)) for uri, schema in schemas.items()])
    if name == "EvidenceBundle":
        schema = schemas["urn:kalama:standalone-evidence-collector:contracts:v1:evidence-bundle"]
    else:
        definitions = schemas["urn:kalama:standalone-evidence-collector:contracts:v1:definitions"]
        schema = {"$ref": f"{definitions['$id']}#/$defs/{name}"}
    return Draft202012Validator(schema, registry=registry, format_checker=FormatChecker())


def load_json_contract(path):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def assert_valid(case, validator, value):
    errors = list(validator.iter_errors(value))
    case.assertFalse(errors, "\n".join(error.message for error in errors))


class EvidenceCollectorFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index = load_json("acceptance_cases.json")
        cls.bundle = load_json("valid/complete_partial_bundle.json")
        cls.fragments = load_json("valid/acceptance_valid_fragments.json")

    def test_registry_covers_v01_v20_and_t01_t20(self):
        self.assertEqual(EXPECTED_IDS, [item["id"] for item in self.index["cases"]])
        for item in self.index["cases"]:
            self.assertTrue((FIXTURES / item["fixture"]).is_file())
            self.assertTrue(item["assertion"] and item["expected"])

    def test_registry_lists_every_json_fixture(self):
        listed = set(self.index["valid_fixtures"] + self.index["negative_fixtures"])
        actual = {str(p.relative_to(FIXTURES)) for p in FIXTURES.rglob("*.json")
                  if p.name != "acceptance_cases.json"}
        self.assertEqual(listed, actual)

    def test_complete_bundle_validates_against_authoritative_v1_schema(self):
        assert_valid(self, validator_for("EvidenceBundle"), self.bundle)

    def test_current_request_and_uppercase_bundle_status(self):
        self.assertEqual("PARTIAL", self.bundle["collection_status"])
        request = self.bundle["request"]
        self.assertTrue({"target_reference", "scanner", "scope", "limits"} <= set(request))
        self.assertEqual("SINGLE", request["scope"]["mode"])
        self.assertEqual(30, request["limits"]["max_collection_duration_seconds"])

    def test_subjects_candidates_and_resources_are_current_identity_records(self):
        identities = self.bundle["identities"]
        self.assertTrue(identities["subjects"] and identities["candidates"] and identities["resources"])
        subjects = {item["subject_id"] for item in identities["subjects"]}
        self.assertIn(request_target := self.bundle["request"]["target"]["identity_id"], subjects)
        self.assertNotEqual(subjects, {item["candidate_id"] for item in identities["candidates"]})
        self.assertTrue(all(item["subject_kind"] for item in identities["subjects"]))

    def test_all_49_predicates_have_subject_type_and_cardinality(self):
        definitions = json.loads((CONTRACTS / "definitions.schema.json").read_text(encoding="utf-8"))
        required = set(definitions["$defs"]["PredicateRegistry"]["properties"]["predicates"]["required"])
        predicates = self.bundle["fact_registry"]["predicate_registry"]["predicates"]
        self.assertEqual(49, len(predicates))
        self.assertEqual(required, set(predicates))
        for name, definition in predicates.items():
            self.assertEqual(name, definition["predicate"])
            self.assertIn(definition["subject_type"], {"TARGET", "IMAGE", "CONTAINER", "FINDING",
                                                        "COMPONENT", "COMPONENT_INSTANCE", "CANDIDATE",
                                                        "RESOURCE"})
            self.assertIn(definition["cardinality"], {"ONE", "MANY"})

    def test_canonical_spec_and_bundle_digest_exclude_only_digest(self):
        digest = self.bundle["bundle_digest"]
        unsigned = dict(self.bundle)
        unsigned.pop("bundle_digest")
        encoded = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                             allow_nan=False).encode()
        self.assertEqual(hashlib.sha256(encoded).hexdigest(), digest["value"])
        self.assertRegex(digest["value"], SHA256)
        self.assertEqual(["/bundle_digest"], self.bundle["canonical_digest_spec"]["excluded_paths"])
        self.assertEqual("KALAMA-CANONICAL-JSON-V1",
                         self.bundle["canonical_digest_spec"]["canonicalization"])

    def test_observation_provenance_and_lineage_ids_resolve(self):
        identities = self.bundle["identities"]
        subjects = {item["subject_id"] for item in identities["subjects"]}
        sources = {item["source_identity_id"] for item in self.bundle["sources"]}
        acquisitions = {item["acquisition_event_id"] for item in self.bundle["acquisitions"]}
        snapshots = {item["snapshot_identity_id"] for item in self.bundle["snapshots"]}
        contents = {item["content_identity_id"] for item in self.bundle["contents"]}
        evidence = {item["evidence_reference_id"] for item in self.bundle["evidence_references"]}
        attempts = {item["attempt_id"] for item in self.bundle["attempts"]}
        for observation in self.bundle["observations"]:
            if "subject_ref" in observation:
                self.assertIn(observation["subject_ref"], subjects)
            else:
                self.assertNotIn(observation["subject_proposal"]["discovery_ref"], subjects)
            self.assertIn(observation["origin_attempt_id"], attempts)
            provenance = observation["provenance"]
            self.assertTrue({provenance["source_identity_id"], provenance["acquisition_event_id"],
                             provenance["snapshot_identity_id"], provenance["content_identity_id"]})
            self.assertIn(provenance["source_identity_id"], sources)
            self.assertIn(provenance["acquisition_event_id"], acquisitions)
            self.assertIn(provenance["snapshot_identity_id"], snapshots)
            self.assertIn(provenance["content_identity_id"], contents)
            self.assertEqual("json_pointer", provenance["locator"]["kind"])
            self.assertTrue(set(observation["evidence_references"]) <= evidence)

    def test_source_acquisition_snapshot_content_relationships(self):
        source_ids = {item["source_identity_id"] for item in self.bundle["sources"]}
        acquisitions = {item["acquisition_event_id"]: item for item in self.bundle["acquisitions"]}
        content_ids = {item["content_identity_id"] for item in self.bundle["contents"]}
        for acquisition in acquisitions.values():
            self.assertIn(acquisition["source_identity_id"], source_ids)
            self.assertEqual(self.bundle["request"]["request_id"], acquisition["request_id"])
        for snapshot in self.bundle["snapshots"]:
            self.assertIn(snapshot["acquisition_event_id"], acquisitions)
            self.assertIn(snapshot["content_identity_id"], content_ids)

    def test_fact_registry_coverage_origin_and_verification(self):
        registry = self.bundle["fact_registry"]
        predicates = set(registry["predicate_registry"]["predicates"])
        attempts = {item["attempt_id"]: item for item in self.bundle["attempts"]}
        evidence = {item["evidence_reference_id"] for item in self.bundle["evidence_references"]}
        for fact in registry["facts"]:
            self.assertIn(fact["predicate"], predicates)
            self.assertIn(fact["origin_attempt_id"], attempts)
            self.assertIn("verification", fact)
            self.assertTrue(set(fact["evidence_reference_ids"]) <= evidence)
            self.assertIn(fact["status"], {"OBSERVED", "DERIVED", "INFERRED", "UNKNOWN", "CONFLICTING"})

    def test_candidate_resource_identity_is_not_content_identity(self):
        candidates = {item["candidate_id"] for item in self.bundle["identities"]["candidates"]}
        resources = self.bundle["identities"]["resources"]
        self.assertEqual(1, len(candidates))
        for resource in resources:
            self.assertIn(resource["candidate_id"], candidates)
            self.assertNotEqual(resource["resource_id"], resource["candidate_id"])

    def test_partial_fact_publication_rejects_timeout(self):
        attempts = {item["attempt_id"]: item for item in self.bundle["attempts"]}
        for fact in self.bundle["fact_registry"]["facts"]:
            self.assertEqual("ACCEPTED", attempts[fact["origin_attempt_id"]]["fact_publication"])
        self.assertEqual("PARTIAL", self.bundle["attempts"][0]["state"])
        self.assertEqual("ACCEPTED", self.bundle["attempts"][0]["fact_publication"])
        self.assertEqual("TIMEOUT", load_json("negative/invalid_attempt_publication.json")["attempt"]["state"])

    def test_fragments_cover_scope_budgets_deduplication_and_scheduler(self):
        cases = self.fragments["request_scope_cases"]
        self.assertEqual("RESOLVED", cases["single_exact_finding"]["expected"])
        self.assertEqual("BLOCKED:AMBIGUOUS_SELECTOR", cases["single_multiple_findings"]["expected"])
        self.assertEqual("FAILED:INVALID_REQUEST", cases["selected_without_selector"]["expected"])
        self.assertEqual("FAILED:INVALID_REQUEST", cases["all_with_selector"]["expected"])
        self.assertEqual(1, self.fragments["same_content_different_sources"]["expected_content_objects"])
        self.assertEqual(2, self.fragments["same_content_different_sources"]["expected_provenance_events"])
        self.assertEqual("DISTINCT_RESOURCES_CONFLICTING_CONTENT",
                         self.fragments["conflicting_resources"]["expected"])
        self.assertEqual(2, self.fragments["task_cases"]["candidate_discovery_expansion"]["max_candidate_expansions"])

    def test_negative_observation_fails_current_observation_schema(self):
        fixture = load_json("negative/invalid_observation_locator.json")
        self.assertTrue(list(validator_for("Observation").iter_errors(fixture["observation"])))
        self.assertEqual("INVALID_SOURCE_LOCATOR", fixture["expected_error"])

    def test_timeout_and_superseded_negative_attempts_are_schema_shaped(self):
        for name, state in (("negative/invalid_attempt_publication.json", "TIMEOUT"),
                            ("negative/invalid_superseded_publication.json", "SUPERSEDED")):
            fixture = load_json(name)
            attempt = fixture["attempt"]
            assert_valid(self, validator_for("TaskAttempt"), attempt)
            expected_state = "PARTIAL" if "superseded" in name else state
            self.assertEqual(expected_state, attempt["state"])
            expected_publication = "SUPERSEDED" if "superseded" in name else "ACCEPTED"
            self.assertEqual(expected_publication, attempt["fact_publication"])

    def test_typed_prerequisite_matches_partial_fact_and_verification(self):
        from standalone_evidence_collector.validation import validate_typed_prerequisites

        subject_id = self.bundle["identities"]["subjects"][1]["subject_id"]
        attempt_id = self.bundle["attempts"][0]["attempt_id"]
        fact = {
            "subject": {"identity_kind": "component", "identity_id": subject_id},
            "predicate": "component.version",
            "value": {"value_type": "version", "value": "3.1.4"},
            "origin_attempt_id": attempt_id,
            "verification": {"identity": "PASSED"},
        }
        prerequisite = {
            "kind": "predicate",
            "predicate": "component.version",
            "subject_kind": "COMPONENT",
            "operator": "equals",
            "expected": {"value_type": "version", "value": "3.1.4"},
            "required_verification": {"identity": "PASSED"},
        }
        probe = {"identities": self.bundle["identities"], "attempts": self.bundle["attempts"], "fact_registry": {"facts": [fact]}, "tasks": [{"prerequisites": [prerequisite]}]}
        self.assertTrue(validate_typed_prerequisites(probe))

    def test_negative_budget_identity_and_digest_cases_are_explicit(self):
        budget = load_json("negative/invalid_budget_status.json")
        limits = budget["bundle"]["request"]["limits"]
        self.assertGreater(limits["used_candidates"], limits["max_candidates"])
        identity = load_json("negative/invalid_candidate_resource_identity.json")
        self.assertNotEqual(identity["resources"][0]["content_sha256"],
                            identity["resources"][1]["content_sha256"])
        self.assertEqual("BUNDLE_DIGEST_MISMATCH",
                         load_json("negative/invalid_bundle_digest.json")["expected_error"])

    def test_negative_candidate_resource_fixture_fails_authoritative_schema(self):
        fixture = load_json("negative/invalid_candidate_resource_identity.json")
        for resource in fixture["resources"]:
            self.assertTrue(list(validator_for("ResourceIdentity").iter_errors(resource)))

    def test_bundle_ids_and_sha256_values_are_well_formed(self):
        def visit(value, key=None):
            if isinstance(value, dict):
                for name, child in value.items():
                    visit(child, name)
            elif isinstance(value, list):
                for child in value:
                    visit(child, key)
            elif key and key.endswith("_id") and key not in {"scanner_id", "provider_id", "registry_id", "predicate_registry_id"} and isinstance(value, str):
                self.assertRegex(value, UUID_V4)
            elif key == "value" and isinstance(value, str) and len(value) == 64:
                self.assertRegex(value, SHA256)
        visit(self.bundle)
