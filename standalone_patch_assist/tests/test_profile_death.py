"""Offline fail-closed Death decision checks retained for reference."""
import copy
import unittest

from research_profiles.death_is_not_the_end.decision import decide
from standalone_patch_assist.tests.test_profile_pipeline import synthetic_bundle
from standalone_evidence_collector.tests.test_contract_v2 import v2_candidate_fixture
from standalone_evidence_collector.serialization import with_bundle_digest
from standalone_evidence_collector.validation import validate_bundle
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key


class DeathProfileTests(unittest.TestCase):
    def _implicit_update_bundle(self):
        bundle = v2_candidate_fixture()
        target = bundle["request"]["target"]["identity_id"]
        component = bundle["identities"]["subjects"][1]["subject_id"]
        base, newer = (f"00000000-0000-4000-8000-{number:012d}" for number in (80, 81))
        finding = "00000000-0000-4000-8000-000000000099"
        candidate = "00000000-0000-4000-8000-000000000095"
        bundle["identities"]["subjects"][0]["subject_kind"] = "image"
        bundle["request"]["target"]["identity_kind"] = "image"
        bundle["tasks"][0]["target"]["identity_kind"] = "image"
        for identity_id in (base, newer):
            identity = copy.deepcopy(bundle["identities"]["subjects"][0])
            identity.update(subject_id=identity_id,
                            identity_key=deterministic_hash_key({"image": identity_id}, key_type="candidate"))
            bundle["identities"]["subjects"].append(identity)
        template = bundle["fact_registry"]["relations"][0]

        def add(predicate, subject_kind, subject_id, object_kind, object_id, suffix, temporal=None):
            relation = copy.deepcopy(template)
            relation.update(relation_id=f"00000000-0000-4000-8000-{suffix:012d}", predicate=predicate,
                            subject={"identity_kind": subject_kind, "identity_id": subject_id},
                            object={"identity_kind": object_kind, "identity_id": object_id})
            relation["relation_key"] = deterministic_hash_key(
                {key: relation[key] for key in ("predicate", "subject", "object")}, key_type="relation")
            if temporal is not None:
                relation["temporal_context"] = temporal
            bundle["fact_registry"]["relations"].append(relation)

        add("finding.affects", "finding", finding, "component", component, 70)
        add("finding.affects", "finding", finding, "image", base, 71)
        add("image.derived_from", "image", target, "image", base, 72,
            {"observed_at": "2026-01-01T00:00:00Z", "tag": "app:stable"})
        add("image.supersedes", "image", newer, "image", base, 73,
            {"observed_at": "2026-02-01T00:00:00Z", "tag": "app:stable"})
        add("candidate.applies_to_image", "candidate", candidate, "image", newer, 74)
        add("candidate.compatible", "candidate", candidate, "image", newer, 75)
        for suffix, predicate, value in (
            (76, "target.image.reference", "app:stable"),
            (77, "target.image.digest", "sha256:target-image"),
            (78, "dockerfile.path", "/workspace/Dockerfile"),
            (79, "build.command", "docker build -t app:stable ."),
        ):
            observation = copy.deepcopy(bundle["observations"][0])
            observation.update(observation_id=f"00000000-0000-4000-8000-{suffix:012d}", predicate=predicate,
                               subject_ref=target,
                               observation_key=deterministic_hash_key({"predicate": predicate, "subject": target}, key_type="observation"),
                               value={"value_type": "string", "value": value})
            bundle["observations"].append(observation)
        return with_bundle_digest(bundle)

    def test_implicit_update_selects_same_tag_rebuild_and_rejects_strategy_substitution(self):
        bundle = self._implicit_update_bundle()
        self.assertTrue(validate_bundle(bundle).valid, validate_bundle(bundle).issues)
        result = decide(bundle, {"research_strategy": "IMPLICIT_UPDATE"}, authority=lambda *_: True)
        self.assertEqual("SELECTED", result.status)
        self.assertEqual("IMPLICIT_UPDATE", result.research_strategy_id)
        self.assertIsNone(result.execution_mechanism_id)
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(bundle, {"research_strategy": "IMPLICIT_UPDATE"}).status)

        changed = copy.deepcopy(bundle)
        next(item for item in changed["fact_registry"]["relations"] if item["predicate"] == "image.supersedes")["temporal_context"]["tag"] = "app:patched"
        changed = with_bundle_digest(changed)
        result = decide(changed, {"research_strategy": "IMPLICIT_UPDATE"}, authority=lambda *_: True)
        self.assertEqual("INSUFFICIENT_EVIDENCE", result.status)

        changed = copy.deepcopy(bundle)
        changed["observations"] = [item for item in changed["observations"] if item["predicate"] != "build.command"]
        changed = with_bundle_digest(changed)
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(
            changed, {"research_strategy": "IMPLICIT_UPDATE"}, authority=lambda *_: True).status)

        changed = copy.deepcopy(bundle)
        command = next(item for item in changed["observations"] if item["predicate"] == "build.command")
        conflicting = copy.deepcopy(command)
        conflicting.update(observation_id="00000000-0000-4000-8000-000000000089",
                           observation_key=deterministic_hash_key({"conflict": "build.command"}, key_type="observation"),
                           value={"value_type": "string", "value": "docker build -f alternate.Dockerfile ."})
        changed["observations"].append(conflicting)
        changed = with_bundle_digest(changed)
        self.assertEqual("CONFLICTING_EVIDENCE", decide(
            changed, {"research_strategy": "IMPLICIT_UPDATE"}, authority=lambda *_: True).status)

    def test_explicit_update_generates_prompt_and_validates_from_migration(self):
        import json
        from pathlib import Path
        from standalone_patch_assist.response_contracts import build_direct_response_contract, validate_response

        bundle = self._implicit_update_bundle()
        next(item for item in bundle["fact_registry"]["relations"] if item["predicate"] == "image.supersedes")["temporal_context"]["tag"] = "app:new"
        bundle = with_bundle_digest(bundle)
        result = decide(bundle, {"research_strategy": "EXPLICIT_UPDATE"}, authority=lambda *_: True)
        self.assertEqual("SELECTED", result.status)
        self.assertEqual("EXPLICIT_UPDATE", result.research_strategy_id)

        generation = json.loads((Path(__file__).resolve().parents[1] / "../research_profiles/death_is_not_the_end/generation.json").resolve().read_text())
        validation = generation["strategies"]["EXPLICIT_UPDATE"]["generation"]["validation"]
        contract = build_direct_response_contract("EXPLICIT_UPDATE", "unknown", {
            "fix_strategy": "PROFILE_COMPOSITION", "component_origin": "BASE_IMAGE",
            "fix_source": "CONTAINER_REGISTRY", "fix_selection_policy": "VERIFIED_CANDIDATE",
        }, "PATCH_GENERATION", validation_config=validation)
        candidate = bundle["identities"]["candidates"][0]
        evidence_refs = [item["evidence_reference_id"] for item in bundle["evidence_references"]]
        contract["trusted_context"] = {"target": "app:stable", "cve": "CVE-TEST-0001", "components": ["openssl"],
                                        "evidence_refs": evidence_refs,
                                        "candidates": [{"candidate_id": candidate["candidate_id"], "identity_state": "VERIFIED",
                                                        "provenance_refs": evidence_refs, "name": "openssl", "version": "3.1.4"}]}
        response = {"metadata": {"status": "PATCH_GENERATION", "target": "app:stable", "cve": "CVE-TEST-0001",
                                 "strategy": "EXPLICIT_UPDATE", "components": ["openssl"],
                                 "candidate": {"candidate_id": candidate["candidate_id"], "identity": "openssl", "version": "3.1.4",
                                               "source": "CONTAINER_REGISTRY"},
                                 "language": "POSIX_SH", "context": "BUILD_CONTEXT", "reason": "Change the FROM image and rebuild.",
                                 "evidence": evidence_refs[:1], "requirements": ["Review the build context."], "human_review_required": True},
                    "script": "set -e\nsed -i 's|FROM base:old|FROM base:patched|' /workspace/Dockerfile # openssl\ndocker build -t app:stable .\ntrivy image app:stable\n"}
        checked = validate_response(response, contract, available_evidence_refs=evidence_refs)
        self.assertFalse(checked.valid)
        self.assertEqual("MANUAL_REVIEW", checked.policy_assessment)
        self.assertFalse(any("strategy-forbidden" in error for error in checked.errors))

        response["metadata"]["strategy"] = "IMPLICIT_UPDATE"
        self.assertFalse(validate_response(response, contract, available_evidence_refs=evidence_refs).valid)
        response["metadata"]["strategy"] = "EXPLICIT_UPDATE"
        response["script"] = "set -e\ndocker build -t app:stable .\ntrivy image app:stable\n"
        no_from_change = validate_response(response, contract, available_evidence_refs=evidence_refs)
        self.assertFalse(no_from_change.valid)
        self.assertTrue(any("missing required remediation operation" in error for error in no_from_change.errors))

    def test_overwrite_generates_proposal_without_selecting_execution(self):
        import json
        from pathlib import Path
        from standalone_patch_assist.response_contracts import build_direct_response_contract, validate_response

        bundle = self._implicit_update_bundle()
        target = bundle["request"]["target"]["identity_id"]
        component = next(item["object"]["identity_id"] for item in bundle["fact_registry"]["relations"]
                         if item["predicate"] == "finding.affects" and item["object"]["identity_kind"] == "component")
        candidate = next(item["subject"]["identity_id"] for item in bundle["fact_registry"]["relations"]
                         if item["predicate"] == "candidate.corrects")
        template = bundle["fact_registry"]["relations"][0]
        for suffix, predicate in ((90, "candidate.applies_to_image"), (91, "candidate.compatible")):
            relation = copy.deepcopy(template)
            relation.update(relation_id=f"00000000-0000-4000-8000-{suffix:012d}", predicate=predicate,
                            subject={"identity_kind": "candidate", "identity_id": candidate},
                            object={"identity_kind": "image", "identity_id": target})
            relation["relation_key"] = deterministic_hash_key(
                {key: relation[key] for key in ("predicate", "subject", "object")}, key_type="relation")
            bundle["fact_registry"]["relations"].append(relation)
        for suffix, predicate, value in ((92, "component.location", "/app/lib/openssl.jar"),
                                         (93, "source.path", "/workspace/src/openssl")):
            record = copy.deepcopy(bundle["observations"][0])
            record.update(observation_id=f"00000000-0000-4000-8000-{suffix:012d}", predicate=predicate,
                          subject_ref=component,
                          observation_key=deterministic_hash_key({"predicate": predicate, "subject": component}, key_type="observation"),
                          value={"value_type": "string", "value": value})
            bundle["observations"].append(record)
        bundle = with_bundle_digest(bundle)

        result = decide(bundle, {"research_strategy": "OVERWRITE"}, authority=lambda *_: True)
        self.assertEqual("UNSUPPORTED_MECHANISM", result.status)
        self.assertEqual("OVERWRITE", result.research_strategy_id)
        self.assertIsNone(result.execution_mechanism_id)

        missing_compatibility = copy.deepcopy(bundle)
        missing_compatibility["fact_registry"]["relations"] = [
            item for item in missing_compatibility["fact_registry"]["relations"]
            if not (item["predicate"] == "candidate.compatible" and item["object"]["identity_id"] == target)
        ]
        missing = decide(with_bundle_digest(missing_compatibility), {"research_strategy": "OVERWRITE"}, authority=lambda *_: True)
        self.assertEqual("INSUFFICIENT_EVIDENCE", missing.status)

        generation = json.loads((Path(__file__).resolve().parents[1] / "../research_profiles/death_is_not_the_end/generation.json").resolve().read_text())
        validation = generation["strategies"]["OVERWRITE"]["generation"]["validation"]
        contract = build_direct_response_contract("OVERWRITE", "unknown", {
            "fix_strategy": "PROFILE_COMPOSITION", "component_origin": "ARTIFACT",
            "fix_source": "VENDOR_REPOSITORY", "fix_selection_policy": "VERIFIED_CANDIDATE",
        }, "PATCH_GENERATION", validation_config=validation)
        refs = [item["evidence_reference_id"] for item in bundle["evidence_references"]]
        contract["trusted_context"] = {"target": "app:stable", "cve": "CVE-TEST-0001", "components": ["openssl"],
                                        "evidence_refs": refs,
                                        "candidates": [{"candidate_id": candidate, "identity_state": "VERIFIED",
                                                        "provenance_refs": refs, "name": "openssl", "version": "3.2"}]}
        response = {"metadata": {"status": "PATCH_GENERATION", "target": "app:stable", "cve": "CVE-TEST-0001",
                                 "strategy": "OVERWRITE", "components": ["openssl"],
                                 "candidate": {"candidate_id": candidate, "identity": "openssl", "version": "3.2",
                                               "source": "VENDOR_REPOSITORY"},
                                 "language": "POSIX_SH", "context": "TARGET_IMAGE_BUILD", "reason": "Apply an independent downstream correction.",
                                 "evidence": refs[:1], "requirements": ["Review the candidate and output."], "human_review_required": True},
                    "script": "set -e\ngit apply downstream-openssl-fix.patch\ntrivy image app:stable\n"}
        checked = validate_response(response, contract, available_evidence_refs=refs)
        self.assertFalse(checked.valid)
        self.assertEqual("MANUAL_REVIEW", checked.policy_assessment)
        response["metadata"]["strategy"] = "IMPLICIT_UPDATE"
        self.assertFalse(validate_response(response, contract, available_evidence_refs=refs).valid)

    def test_implicit_update_direct_contract_rejects_explicit_and_overwrite_operations(self):
        from standalone_patch_assist.response_contracts import build_direct_response_contract, validate_response
        import json
        from pathlib import Path

        config = json.loads((Path(__file__).resolve().parents[2] / "research_profiles/death_is_not_the_end/generation.json").read_text())
        config = config["strategies"]["IMPLICIT_UPDATE"]["generation"]["validation"]
        contract = build_direct_response_contract("IMPLICIT_UPDATE", "app:stable", {
            "fix_strategy": "PROFILE_COMPOSITION", "component_origin": "BASE_IMAGE",
            "fix_source": "CONTAINER_REGISTRY", "fix_selection_policy": "SAME_TAG_LINEAGE",
        }, "PATCH_GENERATION", validation_config=config)
        contract["trusted_context"] = {"target": "app:stable", "cve": "CVE-TEST-0001", "components": ["lib"],
                                        "evidence_refs": ["e1"], "candidates": [{"candidate_id": "c1", "identity_state": "VERIFIED",
                                        "provenance_refs": ["e1"], "name": "lib", "version": "2"}]}
        metadata = {"status": "PATCH_GENERATION", "target": "app:stable", "cve": "CVE-TEST-0001", "strategy": "IMPLICIT_UPDATE",
                    "components": ["lib"], "candidate": {"candidate_id": "c1", "identity": "lib", "version": "2",
                    "source": "CONTAINER_REGISTRY"}, "language": "POSIX_SH", "context": "BUILD_CONTEXT", "reason": "Rebuild the same tag.",
                    "evidence": ["e1"], "requirements": [], "human_review_required": True}
        response = {"metadata": metadata, "script": "set -e\ndocker build -t app:stable .\ntrivy image app:stable\n"}
        accepted = validate_response(response, contract, available_evidence_refs=["e1"])
        self.assertEqual("MANUAL_REVIEW", accepted.policy_assessment)
        self.assertFalse(any("strategy-forbidden" in error for error in accepted.errors))
        response["metadata"]["strategy"] = "EXPLICIT_UPDATE"
        changed_strategy = validate_response(response, contract, available_evidence_refs=["e1"])
        self.assertFalse(changed_strategy.valid)
        response["metadata"]["strategy"] = "IMPLICIT_UPDATE"
        for script in ("sed -i 's/app:stable/app:patched/' Dockerfile\ndocker build -t app:stable .\ntrivy image app:stable\n",
                       "git apply fix.patch\ndocker build -t app:stable .\ntrivy image app:stable\n"):
            response["script"] = script
            rejected = validate_response(response, contract, available_evidence_refs=["e1"])
            self.assertTrue(any("strategy-forbidden" in error for error in rejected.errors))

    def test_explicit_update_requires_verified_image_chain(self):
        bundle = v2_candidate_fixture()
        target, base, patched = (f"00000000-0000-4000-8000-{n:012d}" for n in (2, 80, 81))
        finding, candidate = "00000000-0000-4000-8000-000000000099", "00000000-0000-4000-8000-000000000095"
        bundle["identities"]["subjects"][0]["subject_kind"] = "image"
        bundle["request"]["target"]["identity_kind"] = "image"
        bundle["tasks"][0]["target"]["identity_kind"] = "image"
        for identifier in (base, patched):
            identity = copy.deepcopy(bundle["identities"]["subjects"][0])
            identity["subject_id"] = identifier
            identity["identity_key"] = deterministic_hash_key({"image": identifier}, key_type="candidate")
            bundle["identities"]["subjects"].append(identity)
        template = bundle["fact_registry"]["relations"][0]
        def add(predicate, subject_kind, subject, object_kind, obj, n, temporal=None):
            relation = copy.deepcopy(template)
            relation.update(relation_id=f"00000000-0000-4000-8000-{n:012d}", predicate=predicate,
                            subject={"identity_kind": subject_kind, "identity_id": subject},
                            object={"identity_kind": object_kind, "identity_id": obj})
            relation["relation_key"] = deterministic_hash_key({k: relation[k] for k in ("predicate", "subject", "object")}, key_type="relation")
            if temporal:
                relation["temporal_context"] = temporal
            bundle["fact_registry"]["relations"].append(relation)
        add("finding.affects", "finding", finding, "image", base, 70)
        add("image.derived_from", "image", target, "image", base, 71, {"observed_at": "2026-01-01T00:00:00Z", "tag": "old"})
        add("image.supersedes", "image", patched, "image", base, 72, {"observed_at": "2026-02-01T00:00:00Z", "tag": "new"})
        add("candidate.applies_to_image", "candidate", candidate, "image", patched, 73)
        add("candidate.compatible", "candidate", candidate, "image", patched, 74)
        for n, predicate, value in ((75, "target.image.reference", "image:old"), (76, "dockerfile.path", "/app/Dockerfile")):
            observation = copy.deepcopy(bundle["observations"][0])
            observation.update(observation_id=f"00000000-0000-4000-8000-{n:012d}",
                               observation_key=deterministic_hash_key({"id": n}, key_type="observation"), predicate=predicate,
                               subject_ref=target, value={"value_type": "string", "value": value})
            bundle["observations"].append(observation)
        bundle = with_bundle_digest(bundle)
        self.assertTrue(validate_bundle(bundle).valid, validate_bundle(bundle).issues)
        result = decide(bundle, {"research_strategy": "EXPLICIT_UPDATE"}, authority=lambda *_: True)
        self.assertEqual("SELECTED", result.status)
        for mutation in ("same_tag", "wrong_time", "wrong_candidate", "wrong_base"):
            with self.subTest(mutation=mutation):
                changed = copy.deepcopy(bundle)
                relations = changed["fact_registry"]["relations"]
                if mutation == "same_tag":
                    next(item for item in relations if item["predicate"] == "image.supersedes")["temporal_context"]["tag"] = "old"
                elif mutation == "wrong_time":
                    next(item for item in relations if item["predicate"] == "image.supersedes")["temporal_context"]["observed_at"] = "2025-01-01T00:00:00Z"
                elif mutation == "wrong_candidate":
                    changed_relation = next(item for item in relations if item["predicate"] == "candidate.compatible")
                    changed_relation["subject"]["identity_id"] = changed["identities"]["candidates"][0]["candidate_id"]
                    changed_relation["relation_key"] = deterministic_hash_key({k: changed_relation[k] for k in ("predicate", "subject", "object")}, key_type="relation")
                else:
                    changed_relation = next(item for item in relations if item["predicate"] == "finding.affects" and item["object"]["identity_kind"] == "image")
                    changed_relation["object"]["identity_id"] = patched
                    changed_relation["relation_key"] = deterministic_hash_key({k: changed_relation[k] for k in ("predicate", "subject", "object")}, key_type="relation")
                changed = with_bundle_digest(changed)
                self.assertTrue(validate_bundle(changed).valid, validate_bundle(changed).issues)
                self.assertEqual("INSUFFICIENT_EVIDENCE", decide(changed, {"research_strategy": "EXPLICIT_UPDATE"}).status)
        relation = next(item for item in bundle["fact_registry"]["relations"] if item["predicate"] == "candidate.compatible")
        relation["verification"]["status"] = "UNKNOWN"
        result = decide(with_bundle_digest(bundle), {"research_strategy": "EXPLICIT_UPDATE"})
        self.assertEqual("INSUFFICIENT_EVIDENCE", result.status)

    def test_image_identity_alone_does_not_prove_lineage(self):
        bundle = synthetic_bundle(("target.image.reference", "alpine:3.18"),
                                  ("target.image.digest", "sha256:base"),
                                  ("vulnerability.fixed_version", "3.1.5"))
        self.assertEqual("INSUFFICIENT_EVIDENCE", decide(bundle, {}).status)

    def test_missing_evidence_cannot_be_overridden_and_does_not_mutate(self):
        bundle = {"request": {}, "evidence_references": []}
        original = copy.deepcopy(bundle)
        result = decide(bundle, {"fix_strategy": "BASE_IMAGE_CHANGE"})
        self.assertEqual(result.status, "INSUFFICIENT_EVIDENCE")
        self.assertIsNone(result.execution_mechanism_id)
        self.assertTrue(result.applied_rule_ids)
        self.assertEqual(bundle, original)

    def test_only_scoped_referenced_evidence_is_retained(self):
        bundle = {
            "request": {"request_id": "r", "target": "t", "task_definitions": []},
            "tasks": [{"request_id": "r", "target": "t", "attempt_ids": ["a"]}],
            "evidence_references": [{"evidence_reference_id": "e"}],
            "observations": [{"predicate": "component.name", "value": "lib", "status": "CONFIRMED", "origin_attempt_id": "a", "evidence_reference_ids": ["e", "unknown"]}],
        }
        self.assertEqual(decide(bundle, {}).evidence_references, ("e",))
        bundle["observations"][0]["status"] = "CONFLICTING"
        result = decide(bundle, {})
        self.assertEqual(result.status, "CONFLICTING_EVIDENCE")
        self.assertEqual(result.evidence_references, ("e",))

    def test_invalid_inputs(self):
        with self.assertRaises(TypeError):
            decide([], {})
