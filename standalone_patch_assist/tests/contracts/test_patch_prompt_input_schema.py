import copy
import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator, FormatChecker


ROOT = Path(__file__).parents[2]
SCHEMA_PATH = ROOT / "contracts" / "v1" / "patch-prompt-input.schema.json"
FIXTURE_PATH = Path(__file__).parent / "fixtures"
GROUP_IDS = (
    "vulnerability", "component", "environment", "package_management",
    "dependency", "artifact", "build", "runtime", "image",
    "remediation_controls", "evidence", "constraints",
    "supporting_patch_actions", "output_requirements",
)


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


class PatchPromptInputSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = load_json(SCHEMA_PATH)
        cls.validator = Draft202012Validator(cls.schema, format_checker=FormatChecker())
        cls.valid = load_json(FIXTURE_PATH / "valid_package_change.json")

    def assert_valid(self, document):
        errors = sorted(self.validator.iter_errors(document), key=lambda error: list(error.path))
        self.assertEqual([], errors, "\n".join(error.message for error in errors))

    def assert_invalid(self, document):
        self.assertTrue(list(self.validator.iter_errors(document)))

    def test_schema_and_fourteen_group_definitions_are_present(self):
        Draft202012Validator.check_schema(self.schema)
        groups = self.schema["properties"]["collected_facts"]["properties"]
        self.assertEqual(GROUP_IDS, tuple(groups))
        for group_id in GROUP_IDS:
            self.assertIn(group_id.title().replace("_", "") + "Group", self.schema["$defs"])

        index = load_json(ROOT / "contracts" / "v1" / "schema-index.json")
        self.assertEqual(14, len(index["groups"]))
        self.assertTrue(all((ROOT / "contracts" / "v1" / entry["file"]).is_file() for entry in index["groups"]))
        definitions = load_json(ROOT / "contracts" / "v1" / "definitions.schema.json")
        self.assertTrue({"provenance", "verification", "conflict", "missing", "subject_identity"}.issubset(definitions["$defs"]))
        self.assertEqual(
            ["vulnerability.fixed_versions", "component.name", "component.ecosystem", "component.installed_version", "environment.os"],
            definitions["$defs"]["PackageChangeRequirements"]["properties"]["required_fields"]["const"],
        )

    def test_valid_fixture_preserves_separate_channels(self):
        self.assert_valid(self.valid)
        self.assertIn("collected_facts", self.valid)
        self.assertIn("user_controls", self.valid)
        self.assertIn("inferred_information", self.valid)
        self.assertIn("prompt_configuration", self.valid)
        self.assertEqual("PACKAGE_CHANGE", self.valid["user_controls"]["remediation_controls"]["fix_strategy"]["value"])

    def test_each_group_schema_resolves_against_the_versioned_root(self):
        index = load_json(ROOT / "contracts" / "v1" / "schema-index.json")
        for entry in index["groups"]:
            group_schema = load_json(ROOT / "contracts" / "v1" / entry["file"])
            ref = group_schema["$ref"]
            self.assertTrue(ref.startswith(self.schema["$id"] + "#/"), entry["id"])
            definition_name = ref.rsplit("/", 1)[-1]
            group_validator = Draft202012Validator({"$ref": "#/$defs/" + definition_name, "$defs": self.schema["$defs"]}, format_checker=FormatChecker())
            errors = list(group_validator.iter_errors(self.valid["collected_facts"][entry["id"]]))
            self.assertEqual([], errors, entry["id"])

    def test_negative_fixture_is_rejected(self):
        self.assert_invalid(load_json(FIXTURE_PATH / "invalid_package_change_missing_required.json"))

    def test_strategy_specific_required_fields(self):
        cases = {
            "PACKAGE_CHANGE": (),
            "DEPENDENCY_CHANGE": ("manifests",),
            "ARTIFACT_REPLACEMENT": ("locations",),
            "BASE_IMAGE_CHANGE": ("requested_reference", "platform"),
        }
        for strategy, required in cases.items():
            document = copy.deepcopy(self.valid)
            controls = document["user_controls"]["remediation_controls"]
            controls["fix_strategy"]["value"] = strategy
            if strategy == "DEPENDENCY_CHANGE":
                document["collected_facts"]["dependency"]["data"] = {
                    "manifests": ["file://pom.xml"]
                }
                document["collected_facts"]["component"]["data"].update({"name": "demo-lib", "ecosystem": "maven", "installed_version": "1.0.0", "purl": "pkg:maven/example/demo@1.0.0"})
            elif strategy == "ARTIFACT_REPLACEMENT":
                document["collected_facts"]["component"]["data"].update({"installed_version": "1.0.0", "locations": ["/opt/demo/demo.jar"]})
            elif strategy == "BASE_IMAGE_CHANGE":
                document["collected_facts"]["image"]["data"] = {
                    "requested_reference": "fixture/base:2", "platform": "linux/amd64"
                }
                document["collected_facts"]["build"]["data"] = {"base_images": ["fixture/base:2"]}
            self.assert_valid(document)

            if required:
                broken = copy.deepcopy(document)
                group = "dependency" if strategy == "DEPENDENCY_CHANGE" else "component" if strategy == "ARTIFACT_REPLACEMENT" else "image"
                for field in required:
                    broken["collected_facts"][group]["data"].pop(field, None)
                self.assert_invalid(broken)

    def test_unknown_values_and_conflicts_are_explicitly_representable(self):
        document = copy.deepcopy(self.valid)
        document["collected_facts"]["vulnerability"]["facts"] = [{
            "fact_id": "fact-unknown",
            "subject_ref": "vuln-001",
            "field": "applicability",
            "value": None,
            "state": "UNKNOWN",
            "provenance_refs": [],
            "verification": {
                "integrity": "NOT_CHECKED", "authenticity": "NOT_CHECKED",
                "identity": "INCONCLUSIVE", "applicability": "INCONCLUSIVE",
                "freshness": "NOT_CHECKED"
            }
        }]
        document["collected_facts"]["vulnerability"]["conflicts"] = [{
            "conflict_id": "conflict-001", "field": "fixed_versions",
            "fact_refs": ["fact-a", "fact-b"], "resolution_status": "UNRESOLVED"
        }]
        self.assert_valid(document)

    def test_unknown_properties_are_rejected(self):
        document = copy.deepcopy(self.valid)
        document["collected_facts"]["component"]["data"]["invented_fact"] = "no"
        self.assert_invalid(document)


if __name__ == "__main__":
    unittest.main()
