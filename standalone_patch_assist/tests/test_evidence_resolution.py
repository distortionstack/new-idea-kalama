import copy
import json
import hashlib
import unittest

from standalone_patch_assist.assembler.resolution import resolve_evidence

ALLOW_TEST_AUTHORITY = lambda *_: True


def bundle():
    relation = {"predicate": "candidate.corrects", "subject": {"identity_kind": "candidate", "identity_id": "c"},
                "object": {"identity_kind": "finding", "identity_id": "f"}, "evidence_reference_ids": ["e"],
                "origin_attempt_id": "a", "provenance": {"source_identity_id": "s", "acquisition_event_id": "q"},
                "verification": {"status": "VERIFIED", "method": "review"}}
    canonical = json.dumps({k: relation[k] for k in ("predicate", "subject", "object")}, sort_keys=True, separators=(",", ":"))
    relation["relation_key"] = {"key_type": "relation", "canonical_form": canonical, "digest": {"algorithm": "sha256", "value": hashlib.sha256(canonical.encode()).hexdigest()}}
    return {"contract_version": "2.0.0", "request": {"request_id": "r", "target": "t", "contract_version": "2.0.0"},
            "tasks": [{"task_id": "task", "request_id": "r", "target": "t", "attempt_ids": ["a"]}],
            "attempts": [{"attempt_id": "a", "task_id": "task", "state": "COLLECTED", "fact_publication": "ACCEPTED"}],
            "identities": {"subjects": [{"subject_kind": "finding", "subject_id": "f"}], "candidates": [{"candidate_id": "c"}]},
            "sources": [{"source_identity_id": "s", "trust": "trusted"}],
            "acquisitions": [{"acquisition_event_id": "q", "source_identity_id": "s", "request_id": "r", "status": "succeeded"}],
            "evidence_references": [{"evidence_reference_id": "e", "source_identity_id": "s", "acquisition_event_id": "q"}],
            "fact_registry": {"facts": [], "relations": [relation]}, "observations": [{"origin_attempt_id": "a", "evidence_references": ["e"]}]}


class ResolutionTests(unittest.TestCase):
    def test_diagnostics_keep_missing_conflict_and_unverified_distinct(self):
        data = bundle()
        self.assertEqual("UNVERIFIED", resolve_evidence(data, authority=lambda kind, *_: kind == "relation")
                         .relation_diagnostic("candidate.corrects")["status"])
        self.assertEqual("VERIFIED", resolve_evidence(data, authority=ALLOW_TEST_AUTHORITY)
                         .relation_diagnostic("candidate.corrects")["status"])
        self.assertEqual("NOT_FOUND", resolve_evidence(data, authority=ALLOW_TEST_AUTHORITY)
                         .relation_diagnostic("image.derived_from")["status"])
        data["fact_registry"]["relations"][0]["verification"]["status"] = "CONFLICTING"
        self.assertEqual("CONFLICTED", resolve_evidence(data, authority=ALLOW_TEST_AUTHORITY)
                         .relation_diagnostic("candidate.corrects")["status"])

    def test_candidate_availability_requires_matching_scoped_evidence(self):
        data = bundle()
        data["request"]["task_definitions"] = [{"task_definition_id": "d", "provider_id": "candidate-availability"}]
        data["tasks"][0]["task_definition_id"] = "d"
        data["identities"]["candidates"][0]["version"] = "1.2"
        data["identities"]["resources"] = [{"resource_id": "repo", "candidate_id": "c"}]
        for predicate, value in (("package.available_version", "1.2"), ("repository.version_available", True), ("repository.package_available", True)):
            data["observations"].append({"predicate": predicate, "subject_ref": "c", "origin_attempt_id": "a", "status": "OBSERVED",
                "observation_key": {"canonical_form": json.dumps({"candidate": "c", "resource": "repo", "predicate": predicate})},
                "value": {"value_type": "version" if predicate == "package.available_version" else "boolean", "value": value}, "provenance": {"source_identity_id": "s", "acquisition_event_id": "q"}, "evidence_references": ["e"]})
        self.assertEqual(("e",), resolve_evidence(data, authority=ALLOW_TEST_AUTHORITY).candidate_availability("c"))
        self.assertEqual("VERIFIED", resolve_evidence(data, authority=ALLOW_TEST_AUTHORITY)
                         .candidate_availability_diagnostic("c")["status"])
        self.assertEqual("UNVERIFIED", resolve_evidence(data, authority=lambda *_: False)
                         .candidate_availability_diagnostic("c")["status"])
        for change in ("resource", "candidate", "version", "source", "provider"):
            wrong = copy.deepcopy(data)
            if change == "resource": wrong["identities"]["resources"][0]["candidate_id"] = "other"
            if change == "candidate": wrong["observations"][-3]["subject_ref"] = "other"
            if change == "version": wrong["observations"][-3]["value"]["value"] = "1.3"
            if change == "source": wrong["observations"][-3]["provenance"]["source_identity_id"] = "other"
            if change == "provider": wrong["request"]["task_definitions"][0]["provider_id"] = "other"
            self.assertFalse(resolve_evidence(wrong, authority=ALLOW_TEST_AUTHORITY).candidate_availability("c"), change)

    def test_verified_relation_and_legacy(self):
        data = bundle()
        self.assertEqual(1, len(resolve_evidence(data, authority=ALLOW_TEST_AUTHORITY).relations("candidate.corrects", "c", "f")))
        data["sources"][0]["trust"] = "authoritative"
        self.assertEqual(1, len(resolve_evidence(data, authority=ALLOW_TEST_AUTHORITY).relations("candidate.corrects", "c", "f")))
        data["request"]["contract_version"] = "1.0.0"
        self.assertFalse(resolve_evidence(data).relations("candidate.corrects"))
        data["contract_version"] = "1.0.0"
        self.assertFalse(resolve_evidence(data).relations("candidate.corrects"))

    def test_unscoped_missing_provenance_and_conflict(self):
        for change in ("attempt", "reference", "conflict", "rejected", "untrusted", "observation", "key", "fact_conflict", "unknown_state"):
            data = bundle()
            relation = data["fact_registry"]["relations"][0]
            if change == "attempt":
                relation["origin_attempt_id"] = "other"
            elif change == "reference":
                relation["evidence_reference_ids"] = []
            elif change == "untrusted": data["sources"][0]["trust"] = "unknown"
            elif change == "observation": data["observations"] = []
            elif change == "key": relation["relation_key"]["digest"]["value"] = "wrong"
            elif change == "fact_conflict": relation["status"] = "CONFLICTING"
            elif change == "unknown_state": relation["status"] = "UNKNOWN"
            else:
                other = copy.deepcopy(relation)
                other["verification"]["status"] = "REJECTED" if change == "rejected" else "CONFLICTING"
                data["fact_registry"]["relations"].append(other)
            self.assertFalse(resolve_evidence(data).relations("candidate.corrects"), change)


if __name__ == "__main__":
    unittest.main()
