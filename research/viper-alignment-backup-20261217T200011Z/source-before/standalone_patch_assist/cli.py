"""Unified standalone CLI for collection, validation, and prompt generation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from .config import ALLOWED_OBJECTIVES, PromptConfig
from .modules import ModuleError, load_modules, prepare_collection_request
from .pipeline import (
    PipelineError,
    build_collection_request,
    collect_with_generic_service,
    compose_validated_bundle,
    read_json,
    read_json_object_or_literal,
    validate_evidence_bundle,
    write_collection_output,
    write_generation_outputs,
)


STRATEGIES = (
    "PACKAGE_CHANGE",
    "DEPENDENCY_CHANGE",
    "ARTIFACT_REPLACEMENT",
    "BASE_IMAGE_CHANGE",
)


def _strategy(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--strategy", required=True, choices=STRATEGIES)
    parser.add_argument("--modules", help="Patch-generation JSON module configuration path")


def _generation_options(parser: argparse.ArgumentParser, *, output_dir: bool = True) -> None:
    parser.add_argument("--bundle", required=True, help="EvidenceBundle JSON path")
    _strategy(parser)
    parser.add_argument("--objective", choices=sorted(ALLOWED_OBJECTIVES), help="Prompt objective; defaults to PATCH_COMMAND_GENERATION")
    parser.add_argument("--controls", help="JSON object or JSON file with explicit remediation controls")
    parser.add_argument("--config", help="PromptConfig JSON path")
    if output_dir:
        parser.add_argument("--output-dir", default="output", help="Directory for the five generated output files")


def _collection_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--image", required=True, help="Target image identity JSON file or immutable image reference")
    parser.add_argument("--trivy-report", required=True, help="Trivy report JSON path")
    parser.add_argument("--finding", action="append", default=[], help="Finding/CVE selector; repeat for multiple findings")
    parser.add_argument("--supporting-evidence", action="append", default=[], help="Supporting evidence JSON path; repeatable")
    parser.add_argument("--policy", "--collection-policy", dest="policy", help="Collection policy JSON path or inline JSON")
    parser.add_argument("--limits", "--resource-limits", dest="limits", help="Resource limits JSON path or inline JSON")
    parser.add_argument("--output-dir", default="output", help="Directory for collection output")


def _unified_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m standalone_patch_assist.cli",
        description="Standalone Evidence Collector to patch-prompt pipeline (offline-safe).",
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    collect = commands.add_parser("collect", help="Collect and validate an EvidenceBundle through the WP01 service")
    _collection_options(collect)

    generate = commands.add_parser("generate", help="Validate a bundle and generate PATCH_PROMPT_INPUT plus final prompt")
    _generation_options(generate)

    run = commands.add_parser("run", help="Run generic collection followed by prompt generation")
    _collection_options(run)
    _strategy(run)
    run.add_argument("--objective", choices=sorted(ALLOWED_OBJECTIVES), help="Prompt objective; defaults to PATCH_COMMAND_GENERATION")
    run.add_argument("--controls", help="JSON object or JSON file with explicit remediation controls")
    run.add_argument("--config", help="PromptConfig JSON path")

    validate = commands.add_parser("validate", help="Validate an existing EvidenceBundle without generating a prompt")
    validate.add_argument("--bundle", required=True, help="EvidenceBundle JSON path")
    validate.add_argument("--output", help="Optional JSON validation report path")
    return parser


def _legacy_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Generate an evidence-grounded patch prompt offline.")
    parser.add_argument("--bundle", required=True, help="EvidenceBundle JSON path")
    _strategy(parser)
    parser.add_argument("--controls", help="Optional JSON object containing explicit remediation controls")
    parser.add_argument("--config", help="Optional PromptConfig JSON path")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    parser.add_argument("--output", help="Optional output path; stdout is used by default")
    return parser


def _config(path: str | None, strategy: str, objective: str | None = None) -> PromptConfig:
    data: dict[str, Any] = {}
    if path:
        loaded = read_json(path, label="PromptConfig")
        if not isinstance(loaded, dict):
            raise PipelineError("PromptConfig must be a JSON object")
        data.update(loaded)
    data["strategy"] = strategy
    if objective is not None:
        data["objective"] = objective
    try:
        return PromptConfig(**data)
    except (TypeError, ValueError) as exc:
        raise PipelineError(f"invalid PromptConfig: {exc}") from exc


def _controls(value: str | None) -> dict[str, Any] | None:
    if value is None:
        return None
    loaded = read_json_object_or_literal(value, label="controls")
    if not isinstance(loaded, dict):
        raise PipelineError("controls must be a JSON object")
    return loaded


def _image(value: str) -> Any:
    candidate = Path(value)
    if candidate.exists():
        return read_json(candidate, label="image identity")
    if not value.strip():
        raise PipelineError("image identity must be a non-empty reference or JSON file")
    return value


def _collection_request(args: argparse.Namespace) -> dict[str, Any]:
    report = read_json(args.trivy_report, label="Trivy report")
    supporting = _supporting_evidence(args.supporting_evidence)
    policy = read_json_object_or_literal(args.policy, label="collection policy") if args.policy else {}
    limits = read_json_object_or_literal(args.limits, label="resource limits") if args.limits else {}
    return build_collection_request(
        image=_image(args.image),
        trivy_report=report,
        findings=list(args.finding),
        supporting_evidence=supporting,
        policy=policy,
        limits=limits,
    )


def _supporting_evidence(paths: list[str]) -> dict[str, Any]:
    """Merge repeatable caller-supplied evidence files without inventing facts."""

    merged: dict[str, Any] = {}
    for path in paths:
        value = read_json(path, label="supporting evidence")
        if not isinstance(value, dict):
            raise PipelineError("supporting evidence must be a JSON object")
        for key, item in value.items():
            if key == "source_locators" and isinstance(item, dict):
                existing = merged.setdefault(key, {})
                if not isinstance(existing, dict):
                    raise PipelineError("supporting evidence source_locators must be objects")
                existing.update(item)
            elif key == "identities" and isinstance(item, dict):
                existing = merged.setdefault(key, {})
                if not isinstance(existing, dict):
                    raise PipelineError("supporting evidence identities must be objects")
                for identity_kind, records in item.items():
                    if isinstance(records, list):
                        existing.setdefault(identity_kind, []).extend(records)
                    else:
                        raise PipelineError("supporting evidence identity records must be lists")
            elif isinstance(item, list):
                existing = merged.setdefault(key, [])
                if not isinstance(existing, list):
                    raise PipelineError(f"supporting evidence field {key!r} must be consistently typed")
                existing.extend(item)
            elif isinstance(item, dict):
                existing = merged.setdefault(key, {})
                if not isinstance(existing, dict):
                    raise PipelineError(f"supporting evidence field {key!r} must be consistently typed")
                existing.update(item)
            else:
                merged[key] = item
    return merged


def _summary(command: str, **values: Any) -> str:
    return json.dumps({"command": command, **values}, ensure_ascii=False, sort_keys=True, indent=2) + "\n"


def _legacy_main(args: argparse.Namespace) -> int:
    bundle = read_json(args.bundle, label="EvidenceBundle")
    result = compose_validated_bundle(bundle, _config(args.config, args.strategy, getattr(args, "objective", None)), _controls(args.controls), modules=args.modules)
    output = result.prompt if args.format == "text" else json.dumps(result.to_dict(), ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return 0


def _run_command(args: argparse.Namespace) -> int:
    if args.command == "validate":
        bundle = read_json(args.bundle, label="EvidenceBundle")
        report = validate_evidence_bundle(bundle)
        output = _summary("validate", **report)
        if args.output:
            Path(args.output).write_text(output, encoding="utf-8")
        else:
            sys.stdout.write(output)
        return 0

    if args.command == "collect":
        bundle = collect_with_generic_service(_collection_request(args))
        files = write_collection_output(args.output_dir, bundle)
        sys.stdout.write(_summary("collect", bundle_id=bundle.get("bundle_id"), files=files))
        return 0

    modules = load_modules(args.modules) if args.modules else None
    if args.command == "generate":
        bundle = read_json(args.bundle, label="EvidenceBundle")
    else:
        request = _collection_request(args)
        if modules is not None:
            request = prepare_collection_request(request, modules, args.strategy)
        bundle = collect_with_generic_service(request)

    result = compose_validated_bundle(bundle, _config(args.config, args.strategy, getattr(args, "objective", None)), _controls(args.controls), modules=modules)
    files = write_generation_outputs(args.output_dir, bundle, result)
    command = "generate" if args.command == "generate" else "run"
    sys.stdout.write(_summary(command, mode=result.mode, readiness=result.readiness, files=files))
    return 0


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    try:
        # Preserve the original flag-based invocation while routing all new
        # command forms through the unified parser.
        if raw and raw[0].startswith("-") and raw[0] != "--help":
            return _legacy_main(_legacy_parser().parse_args(raw))
        return _run_command(_unified_parser().parse_args(raw))
    except (PipelineError, ModuleError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
