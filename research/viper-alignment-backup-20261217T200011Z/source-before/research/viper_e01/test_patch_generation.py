import json
from pathlib import Path
import tempfile
import unittest

from research.viper_e01.patch_generation import build_packet, review_statistics
from standalone_patch_assist.config import PromptConfig
from standalone_patch_assist.modules import DEFAULT_MODULES, load_modules
from standalone_patch_assist.pipeline import compose_validated_bundle, write_generation_outputs
from standalone_patch_assist.response_contracts import build_direct_response_contract


class PatchGenerationPacketTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.generation = self.root / "generation"
        self.generation.mkdir()
        (self.generation / "evidence_bundle.json").write_text('{"evidence_refs":[]}', encoding="utf-8")
        contract = build_direct_response_contract("PACKAGE_CHANGE", "unknown", {}, "PATCH_GENERATION")
        contract["trusted_context"] = {"target": "image:1", "cve": "CVE-2020-0001", "components": ["example"], "evidence_refs": ["E01"]}
        (self.generation / "contract_configuration.json").write_text(json.dumps(contract))
        prompt_input = {"prompt_configuration": {"output_requirements": {"response_schema": contract["response_schema"]}}}
        (self.generation / "patch_prompt_input.json").write_text(json.dumps(prompt_input))
        (self.generation / "final_prompt.txt").write_text("prompt", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def packet(self, response=None):
        response_path = self.root / "response.txt" if response is not None else None
        if response_path:
            response_path.write_text(response, encoding="utf-8")
        return build_packet(self.generation, self.root / "packet", response_path=response_path)

    def test_missing_response_is_not_run(self):
        out = self.packet()
        record = json.loads((out / "record.json").read_text())
        self.assertTrue(all(q["observation"]["state"] == "NOT_RUN" for q in record["quality"]))
        stats = json.loads((out / "stats.json").read_text())
        self.assertIsNone(stats["remediation_success"])
        self.assertEqual(stats["human_reviews_recorded"], 0)

    def test_bad_response_is_retained_as_error(self):
        out = self.packet("not json")
        record = json.loads((out / "record.json").read_text())
        self.assertEqual(record["quality"][0]["observation"]["state"], "ERROR")
        self.assertTrue((out / "raw_response.txt").exists())
        self.assertIsNone(json.loads((out / "stats.json").read_text())["validator_valid"])

    def test_parsed_response_is_validated_independently(self):
        metadata = {
            "status": "INFORMATION_REQUIRED", "target": "image:1", "cve": "CVE-2020-0001",
            "strategy": "PACKAGE_CHANGE", "components": ["example"], "reason": "Package source unavailable.",
            "evidence": ["E01"], "requirements": ["Package repository metadata"],
        }
        cases = (
            ({}, True),
            ({"reason": []}, False),
            ({
                "status": "PATCH_GENERATION",
                "candidate": {"identity": "example", "version": "2", "source": "repository"},
                "language": "POSIX_SH",
                "context": "TARGET_CONTAINER",
            }, False),
        )
        for number, (change, valid) in enumerate(cases):
            with self.subTest(change=change):
                raw = "```json\n" + json.dumps(metadata | change) + "\n```"
                response = self.root / "response.txt"
                response.write_text(raw, encoding="utf-8")
                out = build_packet(self.generation, self.root / f"packet-{number}", response_path=response)
                stats = json.loads((out / "stats.json").read_text())
                self.assertTrue(stats["parse_success"])
                self.assertEqual(stats["validator_valid"], valid)
                self.assertIsNone(stats["remediation_success"])
                self.assertEqual((out / "raw_response.txt").read_text(), raw)

    def test_generation_bindings_and_response_limit(self):
        fixture = Path(__file__).resolve().parents[2] / "standalone_evidence_collector/fixtures/valid/complete_partial_bundle.json"
        bundle = json.loads(fixture.read_bytes())
        modules = load_modules(DEFAULT_MODULES)
        prompt_module = next(module for module in modules["modules"] if module["kind"] == "PROMPT_CONFIG")
        prompt_module["system"]["config"]["max_output_chars"] = 10
        result = compose_validated_bundle(bundle, PromptConfig(), modules=modules)
        write_generation_outputs(self.generation, bundle, result)
        response = self.root / "response.txt"
        response.write_text("x" * 11, encoding="utf-8")
        out = build_packet(self.generation, self.root / "packet", response_path=response)
        assessment = json.loads((out / "response_assessment.json").read_bytes())
        self.assertIn("max_output_chars", assessment["parse_error"])
        self.assertEqual((out / "raw_response.txt").read_bytes(), response.read_bytes())

        for name, key in (
            ("final_prompt.txt", None),
            ("module_manifest.json", "modules_sha256"),
            ("contract_configuration.json", "trusted_context"),
        ):
            with self.subTest(name=name):
                path = self.generation / name
                original = path.read_bytes()
                if key is None:
                    path.write_bytes(original + b"changed")
                else:
                    document = json.loads(original)
                    document[key] = "changed"
                    path.write_text(json.dumps(document), encoding="utf-8")
                self.assertRaises(ValueError, build_packet, self.generation, self.root / "tampered")
                self.assertFalse((self.root / "tampered").exists())
                path.write_bytes(original)

    def test_review_statistics_only_pairs_completed_decisions(self):
        out = self.packet()
        record = json.loads((out / "record.json").read_bytes())
        checklist = json.loads((out / "checklist.json").read_bytes())
        item = record["quality"][0]
        item["observation"] = {"source": "AUTOMATIC_OBSERVATION", "state": "OBSERVED", "result": "Fixture"}
        item["review_status"] = "PENDING_REVIEW"
        item["reviews"] = [
            {"reviewer_id": reviewer, "decision": decision, "reason": "Fixture",
             "timestamp": "2026-01-01T00:00:00Z"}
            for reviewer, decision in (("first", "PASS"), ("second", "FAIL"))
        ]
        stats = review_statistics(record, checklist)
        self.assertEqual(stats["reviewers"], ["first", "second"])
        self.assertEqual(stats["differing_checks"], 1)
        self.assertEqual(stats["matching_checks"], 0)
        self.assertEqual(stats["pending_checks"], len(checklist["checks"]) - 1)
        self.assertEqual(stats["unreviewed_checks"], stats["pending_checks"])
        item["reviews"][1]["decision"] = "NOT_RUN"
        stats = review_statistics(record, checklist)
        self.assertEqual(stats["paired_checks"], 0)
        self.assertEqual(stats["pending_checks"], len(checklist["checks"]))

    def test_existing_output_is_not_overwritten(self):
        out = self.packet()
        with self.assertRaises(FileExistsError):
            build_packet(self.generation, out)


if __name__ == "__main__":
    unittest.main()
