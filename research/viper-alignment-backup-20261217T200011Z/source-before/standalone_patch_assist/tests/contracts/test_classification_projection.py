import copy
import json
from pathlib import Path
import unittest

from standalone_evidence_collector.serialization import canonical_bytes, with_bundle_digest
from standalone_patch_assist.classification_projection import (
    ProjectionError, ReviewRequired, build_projection, projection_bytes,
    projection_hash, validate_projection,
)
from standalone_patch_assist.research_taxonomy import load_taxonomy


ROOT = Path(__file__).resolve().parents[3]
INPUT = Path(__file__).parent / "fixtures/synthetic-projection-input.json"
BUNDLE = ROOT / "standalone_evidence_collector/fixtures/valid/complete_partial_bundle.json"


class ProjectionTests(unittest.TestCase):
    def setUp(self):
        self.bundle = json.loads(BUNDLE.read_text())
        self.input = json.loads(INPUT.read_text())

    def build(self):
        return build_projection(self.bundle, self.input["case_id"], self.input["dataset_version"], self.input["methods"], self.input["policy"])

    def test_projection_is_deterministic_and_bundle_unchanged(self):
        before = copy.deepcopy(self.bundle)
        one = self.build()
        self.assertEqual(one, self.build())
        self.assertEqual(projection_hash(one), projection_hash(self.build()))
        self.assertEqual(before, self.bundle)
        self.assertEqual(2, len(one["methods"]))
        self.assertEqual({"DOCUMENTED", "OBSERVED_EXECUTION"}, {m["evidence_state"] for m in one["methods"]})
        self.assertEqual("00000000-0000-4000-8000-000000000006", one["evidence"][0]["source_identity_id"])
        self.assertNotIn("locator", str(one))
        taxonomy = load_taxonomy(Path(__file__).parent / "fixtures/synthetic-taxonomy.json")
        alternative = copy.deepcopy(taxonomy)
        alternative["categories"] = alternative["categories"][:1]
        self.assertNotEqual(taxonomy, alternative)
        # No taxonomy parameter exists; external taxonomy choices cannot alter this projection.
        for _taxonomy in (taxonomy, alternative):
            self.assertEqual(projection_bytes(one), projection_bytes(self.build()))

    def test_missing_duplicate_methods_and_invalid_refs(self):
        for mutation in (
            lambda i: i["methods"][0].pop("method_id"),
            lambda i: i["methods"].append(copy.deepcopy(i["methods"][0])),
            lambda i: i["methods"][0].update(evidence_refs=["unknown"]),
            lambda i: i["methods"][0].update(record_ids=["unknown"]),
            lambda i: i["methods"][0].update(evidence_state="PROPOSED"),
            lambda i: i["policy"].update(record_ids=["unknown"]),
            lambda i: i["policy"].update(record_ids=[]),
        ):
            original = copy.deepcopy(self.input)
            with self.subTest(mutation=mutation), self.assertRaises(ProjectionError):
                mutation(self.input)
                self.build()
            self.input = original

    def test_conflict_and_unknown_are_preserved_or_require_review(self):
        for state in ("CONFLICTING", "UNKNOWN"):
            self.bundle["fact_registry"]["facts"][0]["status"] = state
            self.bundle = with_bundle_digest(self.bundle)
            with self.assertRaises(ReviewRequired):
                self.build()
            self.input["policy"]["record_ids"].append(self.bundle["fact_registry"]["facts"][0]["fact_id"])
            projection = self.build()
            self.assertIn(state, [record["state"] for record in projection["records"]])
            self.input["policy"]["record_ids"].pop()

    def test_review_and_leakage_boundary(self):
        self.input["policy"]["review_status"] = "PENDING"
        with self.assertRaises(ReviewRequired):
            self.build()
        self.input["policy"]["review_status"] = "REVIEWED"
        self.input["case_id"] = "PACKAGE_CHANGE-case"
        with self.assertRaises(ReviewRequired):
            self.build()
        self.input["case_id"] = "synthetic-case"
        self.input["policy"]["fix_strategy"] = "PACKAGE_CHANGE"
        with self.assertRaises(ProjectionError):
            self.build()
        del self.input["policy"]["fix_strategy"]
        self.bundle["evidence_references"][0]["quoted_text"] = "historical-classification PACKAGE_CHANGE"
        self.bundle["sources"][0]["locator"]["value"] = "file:///tmp/PACKAGE_CHANGE/case.json"
        self.bundle = with_bundle_digest(self.bundle)
        output = self.build()
        self.assertNotIn("historical-classification", str(output))
        self.assertNotIn("PACKAGE_CHANGE", str(output))
        self.input["policy"]["forbidden_terms"].append("3.1.4")
        with self.assertRaises(ReviewRequired):
            self.build()

    def test_forbidden_terms_match_decoded_values_and_keys(self):
        cases = (
            ("ordinary", "ordinary"),
            ({"nested": {"text": "inside value"}}, "inside value"),
            ({"nested": {"secret-key": "value"}}, "secret-key"),
            ({"items": ["safe", "array-item"]}, "array-item"),
            ({"text": 'quoted "label" here'}, '"label"'),
            ({"text": r"path\private\file"}, "\\private\\"),
            ({"text": "first\nsecond"}, "first\nsecond"),
            ({'key"quoted': "value"}, 'key"quoted'),
            ({"key\\path": "value"}, "key\\path"),
            ({"key\nline": "value"}, "key\nline"),
            ({"text": "MiXeD-CaSe"}, "mixed-case"),
        )
        original = copy.deepcopy(self.bundle)
        for value, forbidden in cases:
            with self.subTest(forbidden=forbidden):
                self.bundle = copy.deepcopy(original)
                self.bundle["observations"][1]["value"] = {"value_type": "object", "value": {"test": value}}
                self.bundle = with_bundle_digest(self.bundle)
                before = copy.deepcopy(self.bundle)
                self.input["policy"]["forbidden_terms"] = [forbidden]
                with self.assertRaises(ReviewRequired):
                    self.build()
                self.assertEqual(before, self.bundle)
                self.input["policy"]["forbidden_terms"] = ["unrelated-forbidden-term"]
                projection = self.build()
                self.assertEqual(projection, self.build())
                self.assertEqual(projection_hash(projection), projection_hash(self.build()))
                self.assertEqual(value, projection["records"][1]["value"]["value"]["test"])
                self.assertEqual(before, self.bundle)

    def test_invalid_projection_and_limits(self):
        projection = self.build()
        projection["records"][0]["evidence_refs"] = ["unknown"]
        with self.assertRaises(ProjectionError):
            validate_projection(projection)
        self.input["methods"] = self.input["methods"] * 51
        with self.assertRaises(ProjectionError):
            self.build()
        self.input["methods"] = []
        with self.assertRaises(ProjectionError):
            self.build()
        self.bundle["bundle_id"] = "invalid"
        with self.assertRaises(ProjectionError):
            self.build()

    def test_numeric_canonicalization(self):
        self.assertEqual(b'{"a":0,"b":1.0,"c":1,"d":1e-07}', canonical_bytes({"d": 1e-7, "c": 1, "b": 1.0, "a": -0.0}))


if __name__ == "__main__":
    unittest.main()
