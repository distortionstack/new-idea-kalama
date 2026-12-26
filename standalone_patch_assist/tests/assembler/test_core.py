import copy
import unittest

from standalone_patch_assist.assembler import (
    APPROVED_STRATEGIES,
    INPUT_GROUPS,
    PatchInputAssembler,
)


def _fact(number, predicate, value, *, subject="component-1", verification=None, status="OBSERVED"):
    return {
        "fact_id": f"fact-{number}",
        "subject": {"identity_kind": "component_instance", "identity_id": subject},
        "predicate": predicate,
        "value": {"value_type": "string", "value": value},
        "status": status,
        "evidence_reference_ids": [f"ref-{number}"],
        "origin_attempt_id": "attempt-1",
        "verification": verification or {
            "integrity": "PASSED", "authenticity": "PASSED", "identity": "PASSED",
            "applicability": "PASSED", "freshness": "PASSED",
        },
    }


def _observation(number, predicate, value, *, subject_ref=None, subject_proposal=None):
    observation = {
        "observation_id": f"observation-{number}",
        "predicate": predicate,
        "value": {"value_type": "string", "value": value},
        "status": "OBSERVED",
        "evidence_references": [f"ref-{number}"],
        "origin_attempt_id": "attempt-1",
    }
    if subject_ref is not None:
        observation["subject_ref"] = subject_ref
    if subject_proposal is not None:
        observation["subject_proposal"] = subject_proposal
    return observation


def _bundle(facts, *, candidates=None, resources=None, subjects=None, observations=None):
    refs = [
        {
            "evidence_reference_id": f"ref-{number}",
            "source_identity_id": "source-1",
            "acquisition_event_id": "acquisition-1",
            "snapshot_identity_id": "snapshot-1",
            "content_identity_id": "content-1",
            "locator": {"kind": "provider_record", "value": f"record/{number}"},
        }
        for number in range(1, 30)
    ]
    subjects = subjects if subjects is not None else [{
        "subject_id": "component-1",
        "subject_kind": "component_instance",
        "identity_key": {"key_type": "component", "canonical_form": "component-1", "digest": "digest"},
        "display_name": "demo component",
    }]
    return {
        "bundle_id": "bundle-1",
        "contract_version": "1.0.0",
        "collection_status": "COLLECTED",
        "identities": {
            "subjects": subjects,
            "candidates": candidates if candidates is not None else [],
            "resources": resources if resources is not None else [],
        },
        "evidence_references": refs,
        "observations": observations if observations is not None else [],
        "fact_registry": {"facts": facts},
        "errors": [], "warnings": [],
        "sources": [{"source_identity_id": "source-1", "authority": "scanner", "trust": "trusted"}],
        "acquisitions": [{"acquisition_event_id": "acquisition-1", "status": "succeeded"}],
        "snapshots": [{"snapshot_identity_id": "snapshot-1", "captured_at": "2026-12-06T00:00:00Z"}],
        "contents": [{"content_identity_id": "content-1", "byte_length": 1}],
    }


class PatchInputAssemblerTests(unittest.TestCase):
    def test_maps_all_fourteen_groups_and_preserves_lineage(self):
        facts = [
            _fact(1, "vulnerability.fixed_version", "2.0.0"),
            _fact(2, "component.name", "demo"),
            _fact(3, "component.ecosystem", "debian"),
            _fact(4, "component.version", "1.0.0"),
            _fact(5, "target.os.name", "debian"),
            _fact(6, "package.manager", "apt"),
            _fact(7, "package.available_version", "2.0.0"),
        ]
        result = PatchInputAssembler().assemble(_bundle(facts), {"FIX_SOURCE": "vendor"}, strategy="PACKAGE_CHANGE")

        self.assertEqual(len(result["groups"]), 14)
        self.assertEqual([number for number, _ in INPUT_GROUPS], [f"{index:02d}" for index in range(1, 15)])
        record = result["groups"]["vulnerability_information"]["fields"]["vulnerability.fixed_version"]["records"][0]
        self.assertEqual(record["evidence_reference_ids"], ["ref-1"])
        self.assertEqual(record["evidence_references"][0]["locator"]["value"], "record/1")
        self.assertEqual(record["provenance"][0]["source"]["authority"], "scanner")
        self.assertEqual(result["remediation_controls"]["fix_source"], "vendor")
        self.assertTrue(result["prompt_readiness"]["ready"])

    def test_computes_all_strategies_without_selecting_one(self):
        result = PatchInputAssembler().assemble(_bundle([]))
        self.assertIsNone(result["prompt_readiness"]["selected_strategy"])
        self.assertEqual(result["prompt_readiness"]["status"], "STRATEGY_REQUIRED")
        self.assertEqual(set(result["prompt_readiness"]["strategies"]), set(APPROVED_STRATEGIES))
        self.assertFalse(any(item["ready"] for item in result["prompt_readiness"]["strategies"].values()))

    def test_conflicting_stale_and_inapplicable_evidence_are_not_hidden(self):
        facts = [
            _fact(1, "vulnerability.fixed_version", "2.0.0"),
            _fact(2, "vulnerability.fixed_version", "3.0.0"),
            _fact(3, "component.name", "demo"),
            _fact(4, "component.ecosystem", "debian"),
            _fact(5, "component.version", "1.0.0", verification={
                "integrity": "PASSED", "authenticity": "PASSED", "identity": "PASSED",
                "applicability": "PASSED", "freshness": "FAILED",
            }),
            _fact(6, "target.os.name", "debian"),
            _fact(7, "package.manager", "apt"),
            _fact(8, "package.available_version", "2.0.0", verification={
                "integrity": "PASSED", "authenticity": "PASSED", "identity": "PASSED",
                "applicability": "NOT_APPLICABLE", "freshness": "PASSED",
            }),
        ]
        result = PatchInputAssembler().assemble(_bundle(facts), strategy="PACKAGE_CHANGE")
        self.assertEqual(result["groups"]["vulnerability_information"]["status"], "CONFLICTING")
        self.assertEqual(result["groups"]["component_information"]["status"], "STALE")
        self.assertEqual(result["groups"]["package_management_information"]["status"], "INAPPLICABLE")
        readiness = result["prompt_readiness"]
        self.assertIn("fixed vulnerability version", readiness["strategies"]["PACKAGE_CHANGE"]["conflicts"])
        self.assertIn("installed component version", readiness["strategies"]["PACKAGE_CHANGE"]["stale"])
        self.assertIn("available package version", readiness["strategies"]["PACKAGE_CHANGE"]["optional_inapplicable"])
        self.assertFalse(readiness["ready"])

    def test_observations_are_mapped_and_unknown_is_missing(self):
        bundle = _bundle([])
        bundle["observations"] = [{
            "observation_id": "observation-1",
            "predicate": "component.name",
            "value": {"value_type": "string", "value": "demo"},
            "status": "OBSERVED",
            "subject_ref": "component-1",
            "evidence_references": ["ref-1"],
            "origin_attempt_id": "attempt-1",
        }]
        result = PatchInputAssembler().assemble(bundle)
        field = result["groups"]["component_information"]["fields"]["component.name"]
        self.assertEqual(field["records"][0]["record_type"], "observation")
        self.assertEqual(field["records"][0]["verification"], None)
        self.assertIn("fixed vulnerability version", result["prompt_readiness"]["strategies"]["PACKAGE_CHANGE"]["missing"])

    def test_does_not_mutate_bundle_and_rejects_unknown_strategy(self):
        bundle = _bundle([_fact(1, "component.name", "demo")])
        original = copy.deepcopy(bundle)
        PatchInputAssembler().assemble(bundle, {"FIX_STRATEGY": "PACKAGE_CHANGE"})
        self.assertEqual(bundle, original)
        with self.assertRaises(ValueError):
            PatchInputAssembler().assemble(bundle, strategy="INFERRED_STRATEGY")

    def test_base_image_candidate_identity_is_preserved_for_actions(self):
        candidate = {
            "candidate_id": "candidate-1",
            "candidate_type": "base_image",
            "display_name": "debian:stable",
        }
        result = PatchInputAssembler().assemble(_bundle([], candidates=[candidate]))
        self.assertEqual(result["groups"]["supporting_patch_actions"]["candidate_identities"], [candidate])

    def test_target_architecture_populates_environment_and_image_platform(self):
        result = PatchInputAssembler().assemble(_bundle([
            _fact(1, "target.image.reference", "example/base:1"),
            _fact(2, "target.architecture", "linux/amd64"),
        ]))
        environment = result["groups"]["environment_information"]["fields"]["target.architecture"]
        image = result["groups"]["image_information"]["fields"]["target.architecture"]
        self.assertEqual(environment["records"][0]["value"], image["records"][0]["value"])
        self.assertEqual(result["groups"]["image_information"]["status"], "PRESENT")

    def test_each_approved_strategy_can_reach_ready_with_its_required_evidence(self):
        facts = [
            _fact(1, "vulnerability.fixed_version", "2.0.0"),
            _fact(2, "component.name", "demo"),
            _fact(3, "component.version", "1.0.0"),
            _fact(4, "component.ecosystem", "maven"),
            _fact(5, "component.purl", "pkg:maven/example/demo@1.0.0"),
            _fact(6, "component.location", "/opt/demo/demo.jar"),
            _fact(7, "target.os.name", "debian"),
            _fact(8, "target.image.reference", "example/demo:1"),
            _fact(9, "target.image.digest", "sha256:abc"),
            _fact(10, "package.manager", "apt"),
            _fact(11, "package.available_version", "2.0.0"),
            _fact(12, "dependency.graph", "graph"),
            _fact(13, "source.path", "/src/pom.xml"),
            _fact(14, "artifact.url", "https://example.invalid/demo-2.0.0.jar"),
            _fact(15, "artifact.digest", "sha256:artifact"),
            _fact(16, "artifact.media_type", "application/java-archive"),
        ]
        candidate = {"candidate_id": "candidate-1", "candidate_type": "base_image", "display_name": "example/base:2"}
        result = PatchInputAssembler().assemble(_bundle(facts, candidates=[candidate]))
        for strategy in APPROVED_STRATEGIES:
            if strategy == "UNIVERSAL_STRATEGY":
                continue
            self.assertTrue(result["prompt_readiness"]["strategies"][strategy]["ready"], strategy)

    def test_conflicting_explicit_strategy_control_is_not_silently_resolved(self):
        result = PatchInputAssembler().assemble(
            _bundle([]), {"FIX_STRATEGY": "BASE_IMAGE_CHANGE"}, strategy="PACKAGE_CHANGE"
        )
        self.assertFalse(result["prompt_readiness"]["ready"])
        self.assertEqual(
            result["prompt_readiness"]["control_conflict"],
            {"control": "BASE_IMAGE_CHANGE", "requested_strategy": "PACKAGE_CHANGE"},
        )

    def test_unsupported_control_is_reported_without_becoming_a_strategy(self):
        result = PatchInputAssembler().assemble(_bundle([]), {"FIX_STRATEGY": "UNKNOWN"})
        self.assertEqual(result["prompt_readiness"]["selected_strategy"], None)
        self.assertEqual(result["prompt_readiness"]["status"], "INFORMATION_REQUIRED")
        self.assertEqual(result["remediation_controls"]["fix_strategy"], "UNKNOWN")

    def test_normalizes_purl_coordinates_without_overwriting_evidence(self):
        purl = "pkg:maven/org.example/demo@1.2.3"
        result = PatchInputAssembler().assemble(_bundle([_fact(1, "component.purl", purl)]))

        record = result["groups"]["component_information"]["fields"]["component.purl"]["records"][0]
        self.assertEqual(record["original"], {"value_type": "string", "value": purl})
        self.assertEqual(record["normalized"]["value_type"], "purl")
        self.assertEqual(record["normalized"]["value"], purl)
        self.assertEqual(record["normalized"]["ecosystem"], "maven")
        self.assertEqual(record["normalized"]["namespace"], "org.example")
        self.assertEqual(record["normalized"]["name"], "demo")
        self.assertEqual(record["normalized"]["version"], "1.2.3")
        self.assertEqual(record["derivation"]["rule"], "parse_purl")
        self.assertEqual(record["provenance"][0]["evidence_reference"]["evidence_reference_id"], "ref-1")
        self.assertNotIn("component.name", result["groups"]["component_information"]["fields"])
        self.assertEqual(result["normalization"]["component"]["purls"][0]["name"], "demo")

    def test_fixed_versions_are_typed_and_installed_candidates_stay_separate(self):
        facts = [
            _fact(1, "vulnerability.fixed_version", "2.0.0, 2.1.0"),
            _fact(2, "package.installed_version", "1.0.0"),
            _fact(3, "package.available_version", "2.0.0"),
        ]
        result = PatchInputAssembler().assemble(_bundle(facts))

        fixed = result["groups"]["vulnerability_information"]["fields"]["vulnerability.fixed_version"]
        self.assertEqual(fixed["normalized_values"][0]["value_type"], "version_collection")
        self.assertEqual(
            fixed["values"],
            [{"value_type": "version", "value": "2.0.0"}, {"value_type": "version", "value": "2.1.0"}],
        )
        versions = result["normalization"]["component"]["versions"]
        self.assertEqual([item["value"] for item in versions["installed"]], ["1.0.0"])
        self.assertEqual([item["value"] for item in versions["candidate"]], ["2.0.0"])
        self.assertEqual([item["value"] for item in versions["fixed"]], ["2.0.0", "2.1.0"])
        self.assertEqual(versions["installed"][0]["role"], "installed")
        self.assertEqual(versions["candidate"][0]["role"], "candidate")

    def test_binds_discovery_ref_proposal_to_unambiguous_registered_subject(self):
        subject = {
            "subject_id": "registered-component",
            "subject_kind": "component",
            "identity_key": {
                "key_type": "candidate",
                "canonical_form": '{"kind":"component","name":"generic-lib","version":"1.2.3"}',
                "digest": "digest",
            },
        }
        proposal = {
            "discovery_ref": "discovery-generic-1",
            "subject_kind": "component",
            "attributes": {"name": "generic-lib", "version": "1.2.3"},
        }
        result = PatchInputAssembler().assemble(
            _bundle([], subjects=[subject], observations=[_observation(
                1, "component.name", "generic-lib", subject_proposal=proposal,
            )])
        )

        record = result["groups"]["component_information"]["fields"]["component.name"]["records"][0]
        self.assertEqual(record["subject_ref"], "registered-component")
        self.assertEqual(record["subject_identity"], subject)
        self.assertEqual(record["subject_proposal"], proposal)

    def test_unresolved_proposals_get_unique_unbound_subjects(self):
        proposals = [
            {
                "discovery_ref": "unregistered-discovery",
                "subject_kind": "component",
                "attributes": {"name": "first"},
            },
            {
                "discovery_ref": "unregistered-discovery",
                "subject_kind": "component",
                "attributes": {"name": "second"},
            },
        ]
        result = PatchInputAssembler().assemble(_bundle(
            [],
            subjects=[],
            observations=[
                _observation(1, "component.name", "first", subject_proposal=proposals[0]),
                _observation(2, "component.name", "second", subject_proposal=proposals[1]),
            ],
        ))

        field = result["groups"]["component_information"]["fields"]["component.name"]
        subject_refs = [record["subject_ref"] for record in field["records"]]
        self.assertEqual(len(set(subject_refs)), 2)
        self.assertNotIn("unregistered-discovery", subject_refs)
        self.assertFalse(field["conflicting"])
        self.assertEqual(
            [record["subject_proposal"] for record in field["records"]],
            proposals,
        )

    def test_distinct_registered_occurrences_remain_separate(self):
        subjects = [
            {
                "subject_id": "component-occurrence-a",
                "subject_kind": "component",
                "identity_key": {
                    "key_type": "candidate",
                    "canonical_form": '{"kind":"component","location":"/a/lib.jar","name":"shared-lib","version":"1.0.0"}',
                    "digest": "digest-a",
                },
            },
            {
                "subject_id": "component-occurrence-b",
                "subject_kind": "component",
                "identity_key": {
                    "key_type": "candidate",
                    "canonical_form": '{"kind":"component","location":"/b/lib.jar","name":"shared-lib","version":"1.0.0"}',
                    "digest": "digest-b",
                },
            },
        ]
        observations = [
            _observation(1, "component.location", "/a/lib.jar", subject_proposal={
                "discovery_ref": "discovery-a",
                "subject_kind": "component",
                "attributes": {"name": "shared-lib", "version": "1.0.0", "location": "/a/lib.jar"},
            }),
            _observation(2, "component.location", "/b/lib.jar", subject_proposal={
                "discovery_ref": "discovery-b",
                "subject_kind": "component",
                "attributes": {"name": "shared-lib", "version": "1.0.0", "location": "/b/lib.jar"},
            }),
        ]
        result = PatchInputAssembler().assemble(_bundle([], subjects=subjects, observations=observations))

        field = result["groups"]["component_information"]["fields"]["component.location"]
        self.assertEqual(
            {record["subject_ref"] for record in field["records"]},
            {"component-occurrence-a", "component-occurrence-b"},
        )
        self.assertFalse(field["conflicting"])

    def test_ambiguous_registered_proposals_do_not_merge_occurrences(self):
        subjects = [
            {
                "subject_id": "component-ambiguous-a",
                "subject_kind": "component",
                "identity_key": {
                    "key_type": "candidate",
                    "canonical_form": '{"kind":"component","name":"ambiguous-lib","version":"1.0.0"}',
                    "digest": "digest-a",
                },
            },
            {
                "subject_id": "component-ambiguous-b",
                "subject_kind": "component",
                "identity_key": {
                    "key_type": "candidate",
                    "canonical_form": '{"kind":"component","name":"ambiguous-lib","version":"1.0.0"}',
                    "digest": "digest-b",
                },
            },
        ]
        proposal = {
            "discovery_ref": "ambiguous-discovery",
            "subject_kind": "component",
            "attributes": {"name": "ambiguous-lib", "version": "1.0.0"},
        }
        result = PatchInputAssembler().assemble(_bundle(
            [],
            subjects=subjects,
            observations=[
                _observation(1, "component.version", "1.0.0", subject_proposal=proposal),
                _observation(2, "component.version", "1.0.0", subject_proposal=proposal),
            ],
        ))

        field = result["groups"]["component_information"]["fields"]["component.version"]
        subject_refs = [record["subject_ref"] for record in field["records"]]
        self.assertEqual(len(set(subject_refs)), 2)
        self.assertTrue(all(subject_ref.startswith("unbound:") for subject_ref in subject_refs))

    def test_candidate_and_resource_component_evidence_stay_out_of_installed_view(self):
        candidates = [{
            "candidate_id": "candidate-package",
            "candidate_type": "package",
            "version": "2.0.0",
        }]
        resources = [{
            "resource_id": "resource-package",
            "resource_type": "artifact",
        }]
        observations = [
            _observation(2, "component.version", "2.0.0", subject_ref="candidate-package"),
            _observation(3, "component.location", "/candidate/lib.jar", subject_ref="candidate-package"),
            _observation(4, "component.location", "/resource/lib.jar", subject_ref="resource-package"),
        ]
        result = PatchInputAssembler().assemble(
            _bundle(
                [_fact(1, "component.version", "1.0.0")],
                candidates=candidates,
                resources=resources,
                observations=observations,
            )
        )

        component_fields = result["groups"]["component_information"]["fields"]
        installed_version = component_fields["component.version"]
        self.assertEqual([record["subject_ref"] for record in installed_version["records"]], ["component-1"])
        self.assertFalse(installed_version["conflicting"])
        self.assertNotIn("component.location", component_fields)
        self.assertEqual(
            {record["subject_ref"] for record in result["groups"]["supporting_patch_actions"]["candidate_evidence"]},
            {"candidate-package"},
        )
        self.assertEqual(
            {record["subject_ref"] for record in result["groups"]["supporting_patch_actions"]["resource_evidence"]},
            {"resource-package"},
        )
        self.assertEqual(
            [item["value"] for item in result["normalization"]["component"]["versions"]["installed"]],
            ["1.0.0"],
        )
        self.assertEqual(
            [item["value"] for item in result["normalization"]["component"]["versions"]["candidate"]],
            ["2.0.0"],
        )

    def test_same_registered_subject_with_different_versions_is_conflicting(self):
        result = PatchInputAssembler().assemble(_bundle([
            _fact(1, "component.version", "1.0.0"),
            _fact(2, "component.version", "2.0.0"),
        ]))

        field = result["groups"]["component_information"]["fields"]["component.version"]
        self.assertEqual({record["subject_ref"] for record in field["records"]}, {"component-1"})
        self.assertTrue(field["conflicting"])
        self.assertEqual(field["status"], "CONFLICTING")

    def test_ecosystem_scanner_artifact_os_and_derivation_channels_are_distinct(self):
        bundle = _bundle([
            _fact(1, "component.ecosystem", "Maven"),
            _fact(2, "scanner.finding", "CVE-2099-0001"),
            _fact(3, "artifact.media_type", "Application/Java-Archive"),
            _fact(4, "target.os.name", "debian"),
            _fact(5, "target.os.version", "12"),
        ])
        bundle["request"] = {"scanner": {"scanner_id": "scanner-a", "scanner_version": "1.0"}}
        result = PatchInputAssembler().assemble(bundle)
        normalization = result["normalization"]

        self.assertEqual(normalization["component"]["ecosystem"][0]["value"], "maven")
        self.assertEqual(normalization["scanner"]["context"]["scanner_id"], "scanner-a")
        self.assertEqual(normalization["scanner"]["findings"][0]["value"], "CVE-2099-0001")
        self.assertEqual(normalization["artifact"]["formats"][0]["value"], "application/java-archive")
        self.assertEqual(normalization["environment"]["os_distribution"]["name"][0]["value"], "debian")
        self.assertEqual(normalization["environment"]["os_distribution"]["version"][0]["value"], "12")
        self.assertNotIn("scanner_id", normalization["component"]["ecosystem"][0])
        self.assertNotIn("format", normalization["scanner"]["findings"][0])


if __name__ == "__main__":
    unittest.main()
