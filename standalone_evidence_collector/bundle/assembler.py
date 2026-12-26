"""Minimal assembler for frozen v1 EvidenceBundle values.

The assembler is deliberately a publication boundary: task and attempt history
is retained, while observations and facts are copied only from attempts that
are explicitly publishable.  Provider identity output is never merged into
the supplied identity records.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any, Iterable, Mapping

from standalone_evidence_collector.serialization import (
    canonical_bytes,
    serialize_bundle,
    with_bundle_digest,
)
from standalone_evidence_collector.validation import (
    is_uuid_v4,
    validate_bundle,
)


CONTRACT_VERSION = "1.0.0"
PREDICATE_REGISTRY_ID = "urn:kalama:standalone-evidence-collector:predicates:initial-slice"
PREDICATE_REGISTRY_VERSION = "1.0.0"
SUCCESS_STATES = frozenset({"SUCCESS", "PARTIAL", "COLLECTED", "COMPLETED", "AVAILABLE"})
REJECTED_STATES = frozenset({"FAILED", "TIMEOUT", "SUPERSEDED", "BLOCKED", "SKIPPED", "NOT_APPLICABLE"})


class BundleAssemblyError(ValueError):
    """The supplied normalized records cannot form a valid v1 bundle."""


def _as_record(value: Any) -> dict[str, Any]:
    if hasattr(value, "to_record") and callable(value.to_record):
        value = value.to_record()
    if not isinstance(value, Mapping):
        raise BundleAssemblyError("bundle inputs must be mappings or to_record values")
    return deepcopy(dict(value))


def _records(values: Any) -> list[dict[str, Any]]:
    if values is None:
        return []
    if isinstance(values, Mapping):
        values = values.values()
    try:
        return [_as_record(value) for value in values]
    except TypeError as exc:
        raise BundleAssemblyError("bundle inputs must be iterable") from exc


def _identity_records(value: Any) -> dict[str, list[dict[str, Any]]]:
    if value is None:
        value = {}
    if not isinstance(value, Mapping):
        raise BundleAssemblyError("identities must be a mapping")
    return {
        "subjects": _stable(_records(value.get("subjects", ())), "subject_id"),
        "candidates": _stable(_records(value.get("candidates", ())), "candidate_id"),
        "resources": _stable(_records(value.get("resources", ())), "resource_id"),
    }


def _stable(records: Iterable[Mapping[str, Any]], *keys: str) -> list[dict[str, Any]]:
    values = [_as_record(record) for record in records]

    def sort_key(record: Mapping[str, Any]) -> tuple[str, str]:
        for key in keys:
            value = record.get(key)
            if value is not None:
                return str(value), ""
        return "", json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    return sorted(values, key=sort_key)


def _deterministic_uuid(key_type: str, value: Any) -> str:
    """Return a stable UUID-shaped v4 identifier without random state."""

    digest = bytearray(hashlib.sha256(canonical_bytes({"key_type": key_type, "value": value})).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    raw = digest.hex()
    return f"{raw[:8]}-{raw[8:12]}-{raw[12:16]}-{raw[16:20]}-{raw[20:]}"


def _state(record: Mapping[str, Any]) -> str:
    return str(record.get("state", record.get("status", ""))).upper()


def _provider_result_has_publishable_output(provider_result: Mapping[str, Any]) -> bool:
    output = provider_result.get("output")
    if not isinstance(output, Mapping):
        return False
    output_type = output.get("output_type")
    if output_type == "observation_batch":
        return bool(output.get("observations"))
    if output_type == "fact_registry":
        registry = output.get("registry")
        return isinstance(registry, Mapping) and bool(registry.get("facts"))
    if output_type == "identity_batch":
        # Identity-only tasks are a valid publication boundary even though
        # they do not add observations or facts to this bundle.
        return True
    return False


def _attempt_is_publishable(attempt: Mapping[str, Any], provider_result: Mapping[str, Any] | None = None) -> bool:
    state = _state(attempt)
    publication = str(attempt.get("fact_publication", "")).upper()
    if state not in SUCCESS_STATES or publication != "ACCEPTED":
        return False
    if attempt.get("superseded_by_attempt_id") is not None:
        return False
    if attempt.get("valid") is False or str(attempt.get("validation_state", "VALID")).upper() in {"INVALID", "REJECTED"}:
        return False
    if provider_result is not None and str(provider_result.get("status", "")).upper() not in SUCCESS_STATES:
        return False
    if provider_result is not None and not _provider_result_has_publishable_output(provider_result):
        return False
    return True


def _merge_by_id(*groups: Iterable[Mapping[str, Any]], key: str) -> list[dict[str, Any]]:
    result: dict[Any, dict[str, Any]] = {}
    for group in groups:
        for item in group:
            record = _as_record(item)
            identity = record.get(key)
            if identity is None:
                identity = _deterministic_uuid(key, record)
                record[key] = identity
            current = result.get(identity)
            if current is None:
                result[identity] = record
            elif current != record:
                raise BundleAssemblyError(f"conflicting records for {key}={identity}")
    return _stable(result.values(), key)


def _default_predicate_registry() -> dict[str, Any]:
    """Build the required v1 registry from the frozen predicate names."""

    path = Path(__file__).parents[1] / "contracts" / "v1" / "definitions.schema.json"
    try:
        definitions = json.loads(path.read_text(encoding="utf-8"))
        names = definitions["$defs"]["PredicateRegistry"]["properties"]["predicates"]["required"]
    except (OSError, KeyError, json.JSONDecodeError) as exc:
        raise BundleAssemblyError("unable to load the frozen predicate registry") from exc

    component_types = {"component"}
    subject_types = {
        "target": "TARGET", "component": "COMPONENT", "vulnerability": "FINDING",
        "scanner": "FINDING", "package": "COMPONENT", "repository": "RESOURCE",
        "artifact": "RESOURCE", "source": "RESOURCE", "dependency": "COMPONENT",
        "runtime": "RESOURCE", "build": "RESOURCE", "dockerfile": "RESOURCE",
        "container": "CONTAINER", "policy": "TARGET", "collection": "TARGET",
    }
    value_type_by_suffix = {
        "digest": "digest", "purl": "uri", "url": "uri", "version": "version",
        "version_available": "boolean", "package_available": "boolean",
        "freshness": "string", "completeness": "string",
    }
    predicates: dict[str, dict[str, Any]] = {}
    for name in names:
        prefix, suffix = name.split(".", 1)
        value_type = value_type_by_suffix.get(suffix, "string")
        if name in {"scanner.finding", "dependency.graph", "policy.constraint"}:
            value_type = "object"
        predicates[name] = {
            "predicate": name,
            "subject_type": subject_types.get(prefix, "RESOURCE"),
            "value_types": [value_type],
            "cardinality": "MANY",
            "description": "Initial-slice typed predicate",
            "required_provenance": True,
        }
    return {
        "registry_id": PREDICATE_REGISTRY_ID,
        "version": PREDICATE_REGISTRY_VERSION,
        "predicates": predicates,
    }


def _predicate_registry(registries: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    selected: dict[str, Any] | None = None
    for registry in registries:
        value = registry.get("predicate_registry") if isinstance(registry, Mapping) else None
        if isinstance(value, Mapping):
            value = _as_record(value)
            if selected is None:
                selected = value
            elif selected != value:
                raise BundleAssemblyError("provider predicate registries conflict")
    return selected or _default_predicate_registry()


def _canonical_spec(bundle_fields: Iterable[str]) -> dict[str, Any]:
    return {
        "algorithm": "sha256",
        "encoding": "hex",
        "canonicalization": "KALAMA-CANONICAL-JSON-V1",
        "object_key_order": "LEXICOGRAPHIC_UNICODE_CODEPOINT",
        "array_order": "SCHEMA_DECLARED_ORDER;_SET_FIELDS_SORTED_BY_TYPED_KEY",
        "included_paths": [f"/{field}" for field in bundle_fields if field != "bundle_digest"],
        "excluded_paths": ["/bundle_digest"],
        "bundle_digest_excluded": True,
    }


def _derived_evidence_reference(observation: Mapping[str, Any], references: list[dict[str, Any]]) -> list[str]:
    provenance = observation.get("provenance")
    if not isinstance(provenance, Mapping):
        return []
    existing = {
        (item.get("source_identity_id"), item.get("acquisition_event_id"), item.get("snapshot_identity_id"), item.get("content_identity_id"), json.dumps(item.get("locator"), sort_keys=True)): item
        for item in references
    }
    locator = provenance.get("locator")
    signature = (
        provenance.get("source_identity_id"), provenance.get("acquisition_event_id"),
        provenance.get("snapshot_identity_id"), provenance.get("content_identity_id"),
        json.dumps(locator, sort_keys=True),
    )
    reference = existing.get(signature)
    if reference is None:
        reference = {
            "evidence_reference_id": _deterministic_uuid("evidence-reference", dict(provenance)),
            "source_identity_id": provenance.get("source_identity_id"),
            "acquisition_event_id": provenance.get("acquisition_event_id"),
            "snapshot_identity_id": provenance.get("snapshot_identity_id"),
            "content_identity_id": provenance.get("content_identity_id"),
            "locator": deepcopy(locator),
        }
        references.append(reference)
    return [reference["evidence_reference_id"]]


@dataclass(frozen=True)
class EvidenceBundleAssembler:
    """Assemble one immutable-shaped v1 bundle from normalized records."""

    validate: bool = True

    def assemble(
        self,
        request: Mapping[str, Any],
        provider_results: Iterable[Any] = (),
        identities: Mapping[str, Any] | None = None,
        tasks: Iterable[Any] = (),
        attempts: Iterable[Any] = (),
        *,
        attempt_history: Iterable[Any] | None = None,
        sources: Iterable[Any] = (),
        acquisitions: Iterable[Any] = (),
        contents: Iterable[Any] = (),
        snapshots: Iterable[Any] = (),
        evidence_references: Iterable[Any] = (),
        provenance: Mapping[str, Any] | None = None,
        errors: Iterable[Any] = (),
        warnings: Iterable[Any] = (),
        observations: Iterable[Any] = (),
        bundle_id: str | None = None,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(request, Mapping):
            raise BundleAssemblyError("request must be a mapping")
        request_record = _as_record(request)
        contract_version = str(request_record.get("contract_version", CONTRACT_VERSION))
        if isinstance(request_record.get("task_definitions"), list):
            request_record["task_definitions"] = _stable(request_record["task_definitions"], "task_definition_id")
        if isinstance(request_record.get("requested_predicates"), list):
            request_record["requested_predicates"] = sorted(request_record["requested_predicates"])
        results = _records(provider_results)
        task_records = _stable(_records(tasks), "task_id")
        attempt_records = _stable(_records(attempt_history if attempt_history is not None else attempts), "attempt_id")
        attempt_map = {item.get("attempt_id"): item for item in attempt_records}
        result_map = {item.get("attempt_id"): item for item in results}

        provenance = provenance or {}
        if not isinstance(provenance, Mapping):
            raise BundleAssemblyError("provenance must be a mapping")
        source_records = _records(provenance.get("sources", sources))
        acquisition_records = _records(provenance.get("acquisitions", acquisitions))
        content_records = _records(provenance.get("contents", contents))
        snapshot_records = _records(provenance.get("snapshots", snapshots))
        reference_records = _records(provenance.get("evidence_references", evidence_references))

        publishable_ids = {
            attempt_id
            for attempt_id, attempt in attempt_map.items()
            if _attempt_is_publishable(attempt, result_map.get(attempt_id))
        }
        published_observations = _records(observations)
        facts: list[dict[str, Any]] = []
        relations: list[dict[str, Any]] = []
        registries: list[Mapping[str, Any]] = []
        for result in results:
            output = result.get("output")
            if not isinstance(output, Mapping):
                continue
            if result.get("attempt_id") not in publishable_ids:
                continue
            if output.get("output_type") == "observation_batch":
                published_observations.extend(_records(output.get("observations", ())))
            elif output.get("output_type") == "fact_registry":
                registry = output.get("registry")
                if isinstance(registry, Mapping):
                    registries.append(registry)
                    facts.extend(_records(registry.get("facts", ())))
                    relations.extend(_records(registry.get("relations", ())))

        published_observations = [
            item for item in published_observations
            if item.get("origin_attempt_id") in publishable_ids
        ]
        facts = [item for item in facts if item.get("origin_attempt_id") in publishable_ids]
        relations = [item for item in relations if item.get("evidence_reference_ids")]

        for observation in published_observations:
            if not observation.get("evidence_references"):
                observation["evidence_references"] = _derived_evidence_reference(observation, reference_records)

        identities_record = _identity_records(identities)
        source_records = _merge_by_id(source_records, key="source_identity_id")
        acquisition_records = _merge_by_id(acquisition_records, key="acquisition_event_id")
        content_records = _merge_by_id(content_records, key="content_identity_id")
        snapshot_records = _merge_by_id(snapshot_records, key="snapshot_identity_id")
        reference_records = _merge_by_id(reference_records, key="evidence_reference_id")
        task_records = _stable(task_records, "task_id")
        attempt_records = _stable(attempt_records, "attempt_id")
        results = _stable(results, "provider_result_id")

        all_errors = _merge_by_id(_records(errors), *(_records(result.get("errors", ())) for result in results), key="error_id")
        all_warnings = _merge_by_id(_records(warnings), *(_records(result.get("warnings", ())) for result in results), key="warning_id")

        registry = {
            "registry_instance_id": _deterministic_uuid("fact-registry", {
                "request_id": request_record.get("request_id"),
                "facts": facts,
                "relations": relations,
            }),
            "predicate_registry": _predicate_registry(registries),
            "facts": _stable(facts, "fact_id"),
            "relations": _stable(relations, "relation_id"),
        }
        if contract_version == "2.0.0":
            registry["predicate_registry"]["version"] = "2.0.0"

        task_states = {_state(task) for task in task_records}
        has_rejected = any(_state(attempt) in REJECTED_STATES for attempt in attempt_records)
        publishable_task_ids = {
            attempt.get("task_id")
            for attempt in attempt_records
            if attempt.get("attempt_id") in publishable_ids
        }
        all_tasks_publishable = bool(task_records) and all(
            task.get("task_id") in publishable_task_ids for task in task_records
        )
        exhausted = bool(request_record.get("limits", {}).get("exhausted_limits"))
        if exhausted and publishable_ids:
            collection_status = "PARTIAL"
        elif task_states and task_states <= {"COLLECTED"} and not has_rejected and all_tasks_publishable:
            collection_status = "COLLECTED"
        elif publishable_ids:
            collection_status = "PARTIAL"
        else:
            collection_status = "FAILED"

        timestamp = created_at or request_record.get("requested_at") or "1970-01-01T00:00:00Z"
        seed = {
            "request_id": request_record.get("request_id"),
            "created_at": timestamp,
            "task_ids": [item.get("task_id") for item in task_records],
            "attempt_ids": [item.get("attempt_id") for item in attempt_records],
            "provider_result_ids": [item.get("provider_result_id") for item in results],
        }
        final_bundle_id = bundle_id or _deterministic_uuid("bundle", seed)
        if not is_uuid_v4(final_bundle_id):
            raise BundleAssemblyError("bundle_id must be a canonical lowercase UUID_V4")

        bundle: dict[str, Any] = {
            "bundle_id": final_bundle_id,
            "contract_version": contract_version,
            "created_at": timestamp,
            "collection_status": collection_status,
            "request": request_record,
            "identities": identities_record,
            "sources": source_records,
            "acquisitions": acquisition_records,
            "contents": content_records,
            "snapshots": snapshot_records,
            "evidence_references": reference_records,
            "observations": _stable(published_observations, "observation_id"),
            "fact_registry": registry,
            "tasks": task_records,
            "attempts": attempt_records,
            "provider_results": results,
            "errors": all_errors,
            "warnings": all_warnings,
        }
        bundle["canonical_digest_spec"] = _canonical_spec(bundle)
        bundle = with_bundle_digest(bundle)
        if self.validate:
            validation = validate_bundle(bundle)
            if not validation.valid:
                details = "; ".join(f"{issue.path}: {issue.code}" for issue in validation.issues)
                raise BundleAssemblyError(f"assembled bundle failed cross-record validation: {details}")
        return bundle

    def serialize(self, bundle: Mapping[str, Any]) -> bytes:
        return serialize_bundle(bundle)


BundleAssembler = EvidenceBundleAssembler


def assemble_bundle(*args: Any, **kwargs: Any) -> dict[str, Any]:
    return EvidenceBundleAssembler().assemble(*args, **kwargs)


assemble_evidence_bundle = assemble_bundle
assemble = assemble_bundle


__all__ = [
    "BundleAssembler",
    "BundleAssemblyError",
    "EvidenceBundleAssembler",
    "assemble_bundle",
    "assemble_evidence_bundle",
    "assemble",
]
