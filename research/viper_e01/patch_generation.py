"""Build an offline E01 review packet from a patch-generation run."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from research.viper_e01.contract import checklist_digest, validate_record
from standalone_patch_assist.pipeline import compose_validated_bundle
from standalone_patch_assist.response_contracts import (
    DIRECT_RESPONSE_VERSION,
    parse_compact_response,
    validate_response,
)

CHECKLIST_PATH = Path(__file__).with_name("patch_generation_checklist.json")


def _json_hash(value):
    return sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _verify_generation(files, bundle, prompt_input, contract, schema, manifest):
    config = json.loads(files.get("generation_config.json", "null"))
    modules = None
    if "module_manifest.json" in files:
        modules = manifest["module_configuration"]
        prefix, separator, prompt = files["final_prompt.txt"].partition(b"\n\n")
        if (not separator or prefix != f"MODE: {contract['mode']}".encode("utf-8")
                or sha256(prompt).hexdigest() != manifest["prompt_sha256"]
                or _json_hash(modules) != manifest["modules_sha256"]
                or _json_hash(schema) != manifest["response_schema_sha256"]
                or config is None or config != manifest["generation_config"]):
            raise ValueError("saved module manifest and generation files disagree")
    if config is None:
        return None
    controls = {
        name: item["value"]
        for name, item in prompt_input["user_controls"]["remediation_controls"].items()
        if item["status"] == "SET"
    }
    replay = compose_validated_bundle(bundle, config, controls, modules=modules)
    expected_prompt = f"MODE: {replay.mode}\n\n{replay.prompt}".encode("utf-8")
    if (expected_prompt != files["final_prompt.txt"] or replay.patch_prompt_input != prompt_input
            or replay.formatted["contract_config"] != contract or replay.module_manifest != manifest):
        raise ValueError("saved generation files disagree with replay")
    return config["max_output_chars"]


def review_statistics(record, checklist):
    """Summarize independent decisions in a validated E01 record."""
    validate_record(record, checklist)
    by_check = {
        item["check_id"]: {review["reviewer_id"]: review["decision"] for review in item["reviews"]}
        for item in record["quality"]
    }
    reviewers = sorted({reviewer for reviews in by_check.values() for reviewer in reviews})
    if len(reviewers) > 2:
        raise ValueError("the patch generation evaluation supports two independent reviewers")
    completed = {"PASS", "FAIL", "NOT_APPLICABLE"}
    paired = [
        reviews for reviews in by_check.values()
        if len(reviews) == 2 and all(decision in completed for decision in reviews.values())
    ]
    matching = sum(len(set(reviews.values())) == 1 for reviews in paired)
    return {
        "human_reviews_expected": 2,
        "human_reviews_recorded": len(reviewers),
        "reviewers": reviewers,
        "human_decisions": by_check,
        "reviewed_checks": sum(any(decision in completed for decision in reviews.values()) for reviews in by_check.values()),
        "paired_checks": len(paired),
        "matching_checks": matching,
        "differing_checks": len(paired) - matching,
        "pending_checks": len(by_check) - len(paired),
        "unreviewed_checks": sum(not reviews for reviews in by_check.values()),
    }


def build_packet(generation_dir, output_dir, *, response_path=None, model_id="UNKNOWN",
                 model_config_ref="UNKNOWN", provenance=None, costs=None, origin="RESEARCH",
                 include_deprecated_costs=True):
    source = Path(generation_dir)
    output = Path(output_dir)
    if output.exists():
        raise FileExistsError(output)
    files = {
        name: (source / name).read_bytes()
        for name in ("evidence_bundle.json", "patch_prompt_input.json", "final_prompt.txt",
                     "contract_configuration.json")
    }
    for name in ("module_manifest.json", "generation_config.json", "response_schema.json"):
        if (source / name).exists():
            files[name] = (source / name).read_bytes()
    bundle = json.loads(files["evidence_bundle.json"])
    prompt_input = json.loads(files["patch_prompt_input.json"])
    contract = json.loads(files["contract_configuration.json"])
    schema = prompt_input["prompt_configuration"]["output_requirements"]["response_schema"]
    if (contract.get("version") != DIRECT_RESPONSE_VERSION
            or schema.get("$id") != DIRECT_RESPONSE_VERSION
            or contract.get("response_schema") != schema
            or json.loads(files.get("response_schema.json", json.dumps(schema))) != schema):
        raise ValueError("saved v4 contract, schema and prompt input disagree")
    trusted = contract["trusted_context"]
    manifest = json.loads(files.get("module_manifest.json", "{}"))

    max_output_chars = _verify_generation(files, bundle, prompt_input, contract, schema, manifest)

    raw = Path(response_path).read_bytes() if response_path is not None else None
    response, validation, parse_error = None, None, None
    if raw is not None:
        files["raw_response.txt"] = raw
        try:
            decoded = raw.decode("utf-8")
            if max_output_chars is not None and len(decoded) > max_output_chars:
                raise ValueError("model output exceeds max_output_chars")
            response = parse_compact_response(decoded)
        except ValueError as exc:
            parse_error = str(exc)
        else:
            validation = validate_response(response, contract, available_evidence_refs=trusted["evidence_refs"])

    metadata = response["metadata"] if response else {}
    documents = {}
    if response:
        documents["metadata.json"] = metadata
        if response["script"] is not None:
            files["script_proposal.txt"] = response["script"].encode("utf-8")
    automatic = validation.to_dict() if validation else None
    documents["response_assessment.json"] = {
        "received": raw is not None, "parsed": None if raw is None else response is not None,
        "parse_error": parse_error, "validation": automatic,
    }
    checklist = json.loads(CHECKLIST_PATH.read_bytes())
    refs = list(files)
    quality = []
    for check in checklist["checks"]:
        contract_check = check["id"] == "response_contract"
        if contract_check and automatic is not None:
            state, result = "OBSERVED", json.dumps(automatic, sort_keys=True)
        elif contract_check and parse_error:
            state, result = "ERROR", None
        elif response and not contract_check:
            state, result = "OBSERVED", "Parsed proposal available for independent review."
        else:
            state, result = "NOT_RUN", None
        quality.append({
            "check_id": check["id"],
            "observation": {
                "source": "NONE" if state == "NOT_RUN" else "AUTOMATIC_OBSERVATION",
                "state": state, "result": result,
            },
            "evidence_refs": refs,
            "rationale": None,
            "missing_evidence": ["model response unavailable"] if raw is None else [],
            "limitations": [],
            "verification_method": "v4 parser and validator" if contract_check else None,
            "review_status": "PENDING_REVIEW" if state == "OBSERVED" else state,
            "reviews": [],
        })
    measured = [{
        "id": "prompt-size", "kind": "information_requirements", "state": "AVAILABLE",
        "value": len(files["final_prompt.txt"]), "unit": "bytes",
        "provenance": "Length of saved final_prompt.txt", "evidence_refs": ["final_prompt.txt"],
    }]
    supplied = list(costs or [])
    for kind, unit in (
        ("token_consumption", "tokens"), ("processing_time", "seconds"),
        ("monetary_cost", "USD"), ("human_effort", "person-seconds"), ("retry_count", "count"),
    ):
        if not include_deprecated_costs and kind in ("monetary_cost", "human_effort"):
            continue
        if not any(item["kind"] == kind for item in supplied):
            measured.append({
                "id": kind, "kind": kind, "state": "UNAVAILABLE", "value": None,
                "unit": unit, "provenance": "Measurement unavailable", "evidence_refs": [],
            })
    components = trusted.get("components") or ["UNKNOWN"]
    record = {
        "version": "2", "origin": origin, "experiment_id": "patch-generation-e01",
        "run_id": source.name, "definition_id": manifest.get("modules_sha256", "UNKNOWN"),
        "definition_version": manifest.get("schema", "UNKNOWN"),
        "profile_id": manifest.get("modules_sha256", "UNKNOWN"),
        "model_id": model_id, "model_config_ref": model_config_ref,
        "checklist_version": checklist["version"], "checklist_sha256": checklist_digest(checklist),
        "case": {
            "id": source.name, "environment_id": trusted.get("target") or "UNKNOWN",
            "snapshot_ref": bundle.get("bundle_id") or "UNKNOWN",
            "target_component": components[0], "target_vulnerability": trusted.get("cve") or "UNKNOWN",
            "remediation_objective": manifest.get("objective", "PATCH_COMMAND_GENERATION"),
            "evidence_refs": refs, "related_components": components[1:],
            "verification_criteria": [check["acceptance_criteria"] for check in checklist["checks"]],
        },
        "quality": quality, "cost": measured + supplied,
    }
    review_stats = review_statistics(record, checklist)
    documents["checklist.json"] = checklist
    documents["record.json"] = record
    documents["stats.json"] = {
        "response_received": raw is not None, "parse_success": None if raw is None else response is not None,
        "validator_valid": validation.valid if validation else None,
        **review_stats,
        "remediation_success": None, "cost": record["cost"], "provenance": provenance or {},
    }
    files["review.md"] = (
        "# Patch Generation review packet\n\n"
        "Review the [Final Prompt](final_prompt.txt), [evidence bundle](evidence_bundle.json), "
        "[checklist](checklist.json), and [automatic assessment](response_assessment.json). "
        "Record both independent reviews in [record.json](record.json).\n"
        + ("\nThe [raw response](raw_response.txt) preserves the received bytes.\n" if raw is not None else "")
        + ("\nThe [JSON metadata](metadata.json) contains reason, evidence, and requirements.\n" if response else "")
        + ("\nReview the [Script Proposal](script_proposal.txt).\n" if "script_proposal.txt" in files else "")
    ).encode("utf-8")
    for name, document in documents.items():
        files[name] = (json.dumps(document, indent=2) + "\n").encode("utf-8")
    bindings = {name: sha256(payload).hexdigest() for name, payload in files.items()}
    files["bindings.json"] = (json.dumps(bindings, indent=2, sort_keys=True) + "\n").encode("utf-8")

    output.mkdir(parents=True)
    for name, payload in files.items():
        (output / name).write_bytes(payload)
    return output


def main(argv=None):
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--generation-dir")
    mode.add_argument("--reviewed-record")
    parser.add_argument("--output-dir")
    parser.add_argument("--checklist", type=Path, default=CHECKLIST_PATH)
    parser.add_argument("--response")
    args = parser.parse_args(argv)
    if args.reviewed_record:
        if args.output_dir or args.response:
            parser.error("--reviewed-record only accepts --checklist")
        record = json.loads(Path(args.reviewed_record).read_bytes())
        checklist = json.loads(args.checklist.read_bytes())
        print(json.dumps(review_statistics(record, checklist), indent=2))
    else:
        if not args.output_dir:
            parser.error("--generation-dir requires --output-dir")
        build_packet(args.generation_dir, args.output_dir, response_path=args.response)


if __name__ == "__main__":
    main()
