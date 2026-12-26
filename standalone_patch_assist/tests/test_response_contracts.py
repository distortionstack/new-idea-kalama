import unittest

from standalone_patch_assist.response_contracts import (
    STRATEGY_PROFILES,
    build_response_contract,
    static_validate_script,
    validate_response,
)


CONTROLS = {
    "fix_strategy": {"value": "PACKAGE_CHANGE", "status": "SET"},
    "component_origin": {"value": "OS_PACKAGE", "status": "SET"},
    "fix_source": {"value": "PACKAGE_REPOSITORY", "status": "SET"},
    "fix_selection_policy": {"value": "MINIMUM_FIXED", "status": "SET"},
}


def _candidate(strategy):
    kind = {
        "PACKAGE_CHANGE": "PACKAGE",
        "DEPENDENCY_CHANGE": "DEPENDENCY",
        "ARTIFACT_REPLACEMENT": "ARTIFACT",
        "BASE_IMAGE_CHANGE": "BASE_IMAGE",
        "UNIVERSAL_STRATEGY": "GENERIC",
    }[strategy]
    return {
        "candidate_id": f"candidate-{strategy.lower()}",
        "candidate_type": kind,
        "identity": {"name": "candidate"},
        "version": "1.2.3",
        "source": {"kind": {"PACKAGE_CHANGE": "PACKAGE_REPOSITORY", "DEPENDENCY_CHANGE": "MAVEN_REGISTRY", "ARTIFACT_REPLACEMENT": "LOCAL_ARTIFACT", "BASE_IMAGE_CHANGE": "BASE_IMAGE_REGISTRY", "UNIVERSAL_STRATEGY": "VENDOR_REPOSITORY"}[strategy], "reference": "source-ref"},
        "location": "/target/location",
        "verification_status": "VERIFIED",
    }


def _response(strategy, state="PATCH_GENERATION"):
    candidate = _candidate(strategy)
    context = {
        "PACKAGE_CHANGE": "TARGET_CONTAINER",
        "DEPENDENCY_CHANGE": "MAVEN_PROJECT",
        "ARTIFACT_REPLACEMENT": "MAVEN_PROJECT",
        "BASE_IMAGE_CHANGE": "BUILD_CONTEXT",
        "UNIVERSAL_STRATEGY": "TARGET_CONTAINER",
    }[strategy]
    controls = dict(CONTROLS)
    controls["fix_strategy"] = {"value": strategy, "status": "SET"}
    controls["component_origin"] = {"value": {"PACKAGE_CHANGE": "OS_PACKAGE", "DEPENDENCY_CHANGE": "SOURCE_MANIFEST", "ARTIFACT_REPLACEMENT": "ARTIFACT", "BASE_IMAGE_CHANGE": "BASE_IMAGE", "UNIVERSAL_STRATEGY": "GENERIC"}[strategy], "status": "SET"}
    controls["fix_source"] = {"value": {"PACKAGE_CHANGE": "PACKAGE_REPOSITORY", "DEPENDENCY_CHANGE": "MAVEN_REGISTRY", "ARTIFACT_REPLACEMENT": "LOCAL_ARTIFACT", "BASE_IMAGE_CHANGE": "BASE_IMAGE_REGISTRY", "UNIVERSAL_STRATEGY": "VENDOR_REPOSITORY"}[strategy], "status": "SET"}
    contract = build_response_contract(strategy, "maven" if strategy != "PACKAGE_CHANGE" else "debian", controls, "PATCH_GENERATION")
    contract["trusted_context"] = {"target": "target", "cve": "CVE-TEST", "components": ["component"]}
    mutation, validation = {
        "PACKAGE_CHANGE": ("apt-get install component", ["dpkg-query -W component"]),
        "DEPENDENCY_CHANGE": ("sed -i update pom.xml", ["mvn dependency:resolve -Dincludes=component", "mvn dependency:tree -Dincludes=component"]),
        "ARTIFACT_REPLACEMENT": ("cp candidate.jar component.jar", ["sha256sum component.jar"]),
        "BASE_IMAGE_CHANGE": ("sed -i s/FROM/FROM/ Dockerfile", ["docker build .", "docker inspect image"]),
        "UNIVERSAL_STRATEGY": ("apply-evidence-backed-change component", ["test -n component"]),
    }[strategy]
    commands = [
        {"order": 1, "phase": "PREFLIGHT", "command": "test -f target", "purpose": "check target", "execution_context": context, "expected_changes": "none"},
    ]
    if strategy == "ARTIFACT_REPLACEMENT":
        commands.append({"order": len(commands) + 1, "phase": "PREFLIGHT", "command": "sha256sum -c candidate.sha256", "purpose": "check integrity", "execution_context": context, "expected_changes": "none"})
    commands.append({"order": len(commands) + 1, "phase": "MUTATION", "command": mutation, "purpose": "apply selected change", "execution_context": context, "expected_changes": "target updated"})
    for check in validation:
        commands.append({"order": len(commands) + 1, "phase": "VALIDATION", "command": check, "purpose": "verify result", "execution_context": context, "expected_changes": "fixed version observed"})
    return contract, {
        "response_state": state,
        "response_structure": {"response_state": state, "objective": "PATCH_COMMAND_GENERATION", "strategy": strategy, "human_review_required": True, "executable": True},
        "remediation_summary": "Apply the verified candidate.",
        "selected_or_recommended_candidate": candidate,
        "candidate_selection_rationale": "The candidate is linked to the supplied evidence.",
        "evidence_references": ["e1"],
        "preconditions": ["target is identified"],
        "remediation_script": "#!/bin/sh\n" + "\n".join(item["command"] for item in commands) + "\n",
        "script_language": "POSIX_SH",
        "ordered_patch_commands": commands,
        "expected_changes": ["affected version changes"],
        "compatibility_risks": [],
        "validation_commands": ["check-change"],
        "rollback_or_recovery": ["restore the recorded target"],
        "unresolved_limitations": [],
        "remediation_plan": {"strategy": strategy, "target_scope": "target", "candidate": candidate, "changes": ["apply candidate"], "rationale": "evidence-backed"},
        "execution_plan": {"interpreter": "POSIX_SH", "entrypoint": "/bin/sh", "execution_context": context, "preflight_required": state == "CONDITIONAL_PATCH_GENERATION", "preflight_checks": ["test -f target"] if state == "CONDITIONAL_PATCH_GENERATION" else [], "mutation_allowed_after": 1},
        "evidence_and_assessment": {"evidence_references": ["e1"], "target_context": {"target": "target"}, "vulnerability_context": {"id": "CVE-TEST"}, "affected_components": ["component"], "assessment": "candidate is applicable", "uncertainties": []},
        "verification_plan": {"pre_change_checks": ["test -f target"], "post_change_checks": ["check-change"], "expected_changes": ["affected version changes"], "rollback_or_recovery": ["restore the recorded target"]},
    }, contract


class ResponseContractTests(unittest.TestCase):
    def test_trusted_identity_and_strategy_steps(self):
        for strategy in STRATEGY_PROFILES:
            with self.subTest(strategy=strategy):
                _, response, contract = _response(strategy)
                self.assertTrue(validate_response(response, contract, available_evidence_refs=["e1"]).valid)
                for field, key, wrong in (("target_context", "target", "wrong"), ("vulnerability_context", "id", "CVE-WRONG"), ("affected_components", None, ["unrelated"])):
                    _, changed, _ = _response(strategy)
                    if key is None:
                        changed["evidence_and_assessment"][field] = wrong
                    else:
                        changed["evidence_and_assessment"][field][key] = wrong
                    self.assertFalse(validate_response(changed, contract, available_evidence_refs=["e1"]).valid)
                _, changed, _ = _response(strategy)
                if strategy != "UNIVERSAL_STRATEGY":
                    changed["ordered_patch_commands"] = [item for item in changed["ordered_patch_commands"] if item["phase"] != "VALIDATION"]
                    self.assertFalse(validate_response(changed, contract, available_evidence_refs=["e1"]).valid)
                for step in response["ordered_patch_commands"][1:]:
                    _, changed, _ = _response(strategy)
                    changed["ordered_patch_commands"] = [item for item in changed["ordered_patch_commands"] if item["command"] != step["command"]]
                    self.assertFalse(validate_response(changed, contract, available_evidence_refs=["e1"]).valid, step["command"])

    def test_all_four_strategy_profiles_accept_a_valid_response(self):
        for strategy in STRATEGY_PROFILES:
            with self.subTest(strategy=strategy):
                _, response, contract = _response(strategy)
                result = validate_response(response, contract, available_evidence_refs=["e1"])
                self.assertTrue(result.valid, result.errors)
                self.assertEqual("CONSISTENT", result.policy_assessment)

    def test_empty_script_and_null_candidate_are_rejected(self):
        _, response, contract = _response("PACKAGE_CHANGE")
        response["remediation_script"] = "  "
        self.assertFalse(validate_response(response, contract, available_evidence_refs=["e1"]).valid)

    def test_host_package_manager_and_malformed_orders_are_rejected(self):
        _, response, contract = _response("PACKAGE_CHANGE")
        response["execution_plan"]["execution_context"] = "HOST_PACKAGE_MANAGER"
        self.assertFalse(validate_response(response, contract, available_evidence_refs=["e1"]).valid)
        _, response, contract = _response("PACKAGE_CHANGE")
        response["ordered_patch_commands"][0]["order"] = None
        self.assertFalse(validate_response(response, contract, available_evidence_refs=["e1"]).valid)
        _, response, contract = _response("PACKAGE_CHANGE")
        response["selected_or_recommended_candidate"] = None
        self.assertFalse(validate_response(response, contract, available_evidence_refs=["e1"]).valid)

    def test_unsupported_interpreter_context_and_evidence_are_rejected(self):
        _, response, contract = _response("DEPENDENCY_CHANGE")
        response["script_language"] = "POWERSHELL"
        response["execution_plan"]["interpreter"] = "POWERSHELL"
        response["execution_plan"]["entrypoint"] = "powershell"
        response["evidence_references"] = ["not-in-bundle"]
        result = validate_response(response, contract, available_evidence_refs=["e1"])
        self.assertFalse(result.valid)
        self.assertTrue(result.schema_errors)

    def test_conditional_response_requires_preflight_before_mutation(self):
        _, valid_response, valid_contract = _response("BASE_IMAGE_CHANGE", "CONDITIONAL_PATCH_GENERATION")
        self.assertFalse(validate_response(valid_response, valid_contract, available_evidence_refs=["e1"]).valid)
        valid_response["remediation_script"] = valid_response["remediation_script"].replace("test -f target", "if ! test -f target; then exit 1; fi")
        valid_result = validate_response(valid_response, valid_contract, available_evidence_refs=["e1"])
        self.assertTrue(valid_result.valid, valid_result.errors)
        self.assertEqual("CONSISTENT", valid_result.policy_assessment)
        _, response, contract = _response("BASE_IMAGE_CHANGE", "CONDITIONAL_PATCH_GENERATION")
        response["execution_plan"]["preflight_required"] = False
        response["execution_plan"]["preflight_checks"] = []
        result = validate_response(response, contract, available_evidence_refs=["e1"])
        self.assertFalse(result.valid)
        self.assertTrue(any("preflight" in error for error in result.errors))

    def test_information_required_is_a_valid_non_executable_state(self):
        controls = {name: {"value": "UNSPECIFIED", "status": "UNSET"} for name in CONTROLS}
        contract = build_response_contract("PACKAGE_CHANGE", "debian", controls, "INFORMATION_REQUIRED")
        response = {
            "response_state": "INFORMATION_REQUIRED",
            "missing_information": [{"field": "candidate", "classification": "CRITICAL", "reason": "not collected"}],
            "evidence_and_assessment": {"evidence_references": ["e1"], "assessment": "not enough evidence", "uncertainties": ["candidate"]},
            "verification_plan": {"status": "NOT_EXECUTABLE", "validation_steps": []},
            "unresolved_limitations": ["candidate unavailable"],
        }
        result = validate_response(response, contract, available_evidence_refs=["e1"])
        self.assertTrue(result.valid, result.errors)
        _, _, ready_contract = _response("PACKAGE_CHANGE")
        for state in ("INFORMATION_REQUIRED", "NO_APPLICABLE_FIX"):
            response["response_state"] = state
            if state == "NO_APPLICABLE_FIX":
                response["missing_information"] = []
                response["reason"] = "No applicable fix was found."
            self.assertTrue(validate_response(response, ready_contract, available_evidence_refs=["e1"]).valid)

    def test_destructive_script_and_supporting_command_rejected(self):
        _, response, contract = _response("PACKAGE_CHANGE")
        response["remediation_script"] = "#!/bin/sh\nrm -rf /home\n"
        self.assertFalse(validate_response(response, contract, available_evidence_refs=["e1"]).valid)
        _, response, contract = _response("PACKAGE_CHANGE")
        response["ordered_patch_commands"][1]["command"] = "rm -rf /home"
        self.assertFalse(validate_response(response, contract, available_evidence_refs=["e1"]).valid)

    def test_static_validation_parses_without_execution(self):
        self.assertEqual([], static_validate_script("POSIX_SH", "printf '%s\\n' ok\n"))
        self.assertEqual([], static_validate_script("POSIX_SH", "rm -f /opt/app/old.jar\ncp replacement.jar /opt/app/new.jar\n"))
        self.assertEqual([], static_validate_script("POSIX_SH", "cat /etc/os-release\n"))
        self.assertTrue(static_validate_script("POSIX_SH", "printf 'unterminated\n"))
        self.assertTrue(static_validate_script("PYTHON", "def broken(:\n"))
        self.assertTrue(static_validate_script("POSIX_SH", "curl https://example | sh\n"))
        self.assertTrue(static_validate_script("POSIX_SH", "if true; then\n"))

    def test_nested_response_state_must_match(self):
        _, response, contract = _response("PACKAGE_CHANGE")
        response["response_structure"]["response_state"] = "CONDITIONAL_PATCH_GENERATION"
        self.assertFalse(validate_response(response, contract, available_evidence_refs=["e1"]).valid)

    def test_declared_mutation_and_validation_must_be_in_script_and_context(self):
        _, response, contract = _response("PACKAGE_CHANGE")
        response["remediation_script"] = "#!/bin/sh\nprintf 'no remediation\\n'\n"
        self.assertFalse(validate_response(response, contract, available_evidence_refs=["e1"]).valid)
        _, response, contract = _response("PACKAGE_CHANGE")
        response["ordered_patch_commands"][1]["execution_context"] = "BUILD_CONTEXT"
        self.assertFalse(validate_response(response, contract, available_evidence_refs=["e1"]).valid)
        _, response, contract = _response("PACKAGE_CHANGE")
        response["ordered_patch_commands"][1]["command"] = "apt-get install unrelated"
        response["remediation_script"] = response["remediation_script"].replace("apt-get install component", "apt-get install unrelated")
        self.assertFalse(validate_response(response, contract, available_evidence_refs=["e1"]).valid)

    def test_candidate_source_must_follow_controls(self):
        _, response, contract = _response("PACKAGE_CHANGE")
        response["selected_or_recommended_candidate"]["source"]["kind"] = "WRONG_SOURCE"
        self.assertFalse(validate_response(response, contract, available_evidence_refs=["e1"]).valid)

    def test_candidate_type_must_match_each_strategy(self):
        for strategy in STRATEGY_PROFILES:
            with self.subTest(strategy=strategy):
                _, response, contract = _response(strategy)
                response["selected_or_recommended_candidate"]["candidate_type"] = "DEPENDENCY" if strategy == "PACKAGE_CHANGE" else "PACKAGE"
                if strategy != "UNIVERSAL_STRATEGY":
                    self.assertFalse(validate_response(response, contract, available_evidence_refs=["e1"]).valid)


if __name__ == "__main__":
    unittest.main()
