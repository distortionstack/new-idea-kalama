"""Deterministic cross-record validation for Evidence Collector bundles."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Iterable, Mapping

from .identifiers import (
    deterministic_typed_hash,
    is_typed_hash,
    is_uuid_v4,
    validate_typed_hash,
    validate_uuid_v4,
)
from standalone_evidence_collector.serialization.canonical import bundle_digest, bundle_digest_object, compute_bundle_digest


@dataclass(frozen=True)
class ValidationIssue:
    path: str
    code: str
    message: str


@dataclass(frozen=True)
class ValidationResult:
    issues: tuple[ValidationIssue, ...] = ()

    @property
    def valid(self) -> bool:
        return not self.issues

    def __bool__(self) -> bool:
        return self.valid

    def codes(self) -> tuple[str, ...]:
        return tuple(issue.code for issue in self.issues)


def _result(issues: list[ValidationIssue]) -> ValidationResult:
    return ValidationResult(tuple(issues))


def _issue(issues: list[ValidationIssue], path: str, code: str, message: str) -> None:
    issues.append(ValidationIssue(path, code, message))


def _records(bundle: Mapping[str, Any], *names: str) -> list[Mapping[str, Any]]:
    for name in names:
        value = bundle.get(name)
        if value is not None:
            return [item for item in value if isinstance(item, Mapping)] if isinstance(value, list) else []
    return []


def _identity_records(bundle: Mapping[str, Any], name: str) -> list[Mapping[str, Any]]:
    identities = bundle.get("identities")
    if isinstance(identities, Mapping):
        value = identities.get(name)
        if isinstance(value, list):
            return [item for item in value if isinstance(item, Mapping)]
    return _records(bundle, name, f"{name[:-1]}_identities")


def _index(records: Iterable[Mapping[str, Any]], key: str, issues: list[ValidationIssue], label: str) -> dict[Any, Mapping[str, Any]]:
    result: dict[Any, Mapping[str, Any]] = {}
    for index, record in enumerate(records):
        value = record.get(key)
        if value in result:
            _issue(issues, f"{label}[{index}].{key}", "DUPLICATE_ID", f"duplicate {key}: {value}")
        elif value is not None:
            result[value] = record
    return result


def _uuid_fields(record: Mapping[str, Any], path: str, fields: Iterable[str], issues: list[ValidationIssue]) -> None:
    for field in fields:
        if field in record and record[field] is not None and not is_uuid_v4(record[field]):
            _issue(issues, f"{path}.{field}", "INVALID_UUID_V4", "must be a canonical UUID_V4")


def validate_source_acquisition_snapshot_content(bundle: Mapping[str, Any]) -> ValidationResult:
    issues: list[ValidationIssue] = []
    sources = _records(bundle, "sources", "source_identities")
    acquisitions = _records(bundle, "acquisitions", "acquisition_events")
    snapshots = _records(bundle, "snapshots", "snapshot_identities")
    contents = _records(bundle, "contents", "content_objects")
    source_key, acquisition_key, snapshot_key, content_key = "source_id", "acquisition_id", "snapshot_id", "content_id"
    if sources and "source_identity_id" in sources[0]:
        source_key, acquisition_key, snapshot_key, content_key = "source_identity_id", "acquisition_event_id", "snapshot_identity_id", "content_identity_id"
    source_ids = _index(sources, source_key, issues, "sources")
    acquisition_ids = _index(acquisitions, acquisition_key, issues, "acquisitions")
    snapshot_ids = _index(snapshots, snapshot_key, issues, "snapshots")
    content_ids = _index(contents, content_key, issues, "contents")
    attempts = {record.get("attempt_id"): record for record in _records(bundle, "attempt_history", "attempts")}

    for name, records, fields in (
        ("sources", sources, (source_key,)),
        ("acquisitions", acquisitions, (acquisition_key, "source_id", "source_identity_id", "attempt_id", "request_id")),
        ("snapshots", snapshots, (snapshot_key, "acquisition_id", "acquisition_event_id")),
        ("contents", contents, (content_key,)),
    ):
        for index, record in enumerate(records):
            _uuid_fields(record, f"{name}[{index}]", fields, issues)

    for index, record in enumerate(acquisitions):
        source_id = record.get("source_id", record.get("source_identity_id"))
        if source_id not in source_ids:
            _issue(issues, f"acquisitions[{index}].source_id", "MISSING_SOURCE", "acquisition must reference an existing source")
        attempt_id = record.get("attempt_id")
        if attempt_id is not None and attempt_id not in attempts:
            _issue(issues, f"acquisitions[{index}].attempt_id", "MISSING_ATTEMPT", "acquisition must reference an existing attempt")
        request_id = record.get("request_id")
        bundle_request_id = bundle.get("request", {}).get("request_id") if isinstance(bundle.get("request"), Mapping) else None
        if request_id is not None and bundle_request_id is not None and request_id != bundle_request_id:
            _issue(issues, f"acquisitions[{index}].request_id", "MISSING_REQUEST", "acquisition must reference the current request")
    for index, record in enumerate(snapshots):
        acquisition_id = record.get("acquisition_id", record.get("acquisition_event_id"))
        if acquisition_id not in acquisition_ids:
            _issue(issues, f"snapshots[{index}].acquisition_id", "MISSING_ACQUISITION", "snapshot must reference an existing acquisition")
        content_identity = record.get("content_identity")
        content_ref = record.get("content_ref") or record.get("content_id") or record.get("content_identity_id")
        if content_ref is not None and contents and content_ref not in content_ids:
            _issue(issues, f"snapshots[{index}].content_ref", "MISSING_CONTENT", "snapshot must reference an existing content object")
        if record.get("content_identity_id") is not None and record.get("content_identity_id") not in content_ids:
            _issue(issues, f"snapshots[{index}].content_identity_id", "MISSING_CONTENT", "snapshot must reference an existing content identity")
        if content_identity is None and "content_sha256" in record:
            content_identity = {"algorithm": "SHA256", "digest": record.get("content_sha256"), "byte_length": 0}
        if isinstance(content_identity, Mapping):
            algorithm = content_identity.get("algorithm")
            digest = content_identity.get("digest")
            if isinstance(digest, Mapping):
                algorithm = str(digest.get("algorithm", "")).upper()
                digest = digest.get("value")
            if algorithm != "SHA256" or not isinstance(digest, str) or len(digest) != 64 or digest.lower() != digest or any(char not in "0123456789abcdef" for char in digest):
                _issue(issues, f"snapshots[{index}].content_identity", "INVALID_CONTENT_IDENTITY", "content identity must use lowercase SHA256")
            if not isinstance(content_identity.get("byte_length"), int) or content_identity["byte_length"] < 0:
                _issue(issues, f"snapshots[{index}].content_identity.byte_length", "INVALID_BYTE_LENGTH", "byte_length must be a non-negative integer")
            content = record.get("content_bytes")
            if isinstance(content, (bytes, bytearray)):
                import hashlib
                if hashlib.sha256(content).hexdigest() != digest:
                    _issue(issues, f"snapshots[{index}].content_identity.digest", "CONTENT_DIGEST_MISMATCH", "digest does not match content_bytes")
                if len(content) != content_identity.get("byte_length"):
                    _issue(issues, f"snapshots[{index}].content_identity.byte_length", "CONTENT_LENGTH_MISMATCH", "byte_length does not match content_bytes")
    for index, content in enumerate(contents):
        digest = content.get("digest")
        if isinstance(digest, Mapping):
            algorithm = digest.get("algorithm")
            value = digest.get("value")
            if algorithm != "sha256" or not isinstance(value, str) or len(value) != 64 or value.lower() != value:
                _issue(issues, f"contents[{index}].digest", "INVALID_CONTENT_IDENTITY", "content identity must use lowercase SHA256")
    return _result(issues)


def _all_evidence_ids(bundle: Mapping[str, Any]) -> set[Any]:
    result: set[Any] = set()
    aliases = (
        (("sources", "source_identities"), "source_id"),
        (("acquisitions", "acquisition_events"), "acquisition_id"),
        (("snapshots", "snapshot_identities"), "snapshot_id"),
        (("contents", "content_objects"), "content_id"),
    )
    for names, key in aliases:
        records = _records(bundle, *names)
        if names[0] == "sources": key = "source_identity_id" if records and "source_identity_id" in records[0] else key
        if names[0] == "acquisitions": key = "acquisition_event_id" if records and "acquisition_event_id" in records[0] else key
        if names[0] == "snapshots": key = "snapshot_identity_id" if records and "snapshot_identity_id" in records[0] else key
        if names[0] == "contents": key = "content_identity_id" if records and "content_identity_id" in records[0] else key
        result.update(record.get(key) for record in records)
    return {item for item in result if item is not None}


def validate_observation_provenance(bundle: Mapping[str, Any]) -> ValidationResult:
    issues: list[ValidationIssue] = []
    evidence_ids = _all_evidence_ids(bundle)
    evidence_references = _index(_records(bundle, "evidence_references"), "evidence_reference_id", issues, "evidence_references")
    source_ids = {record.get("source_identity_id", record.get("source_id")) for record in _records(bundle, "sources", "source_identities")}
    acquisition_ids = {record.get("acquisition_event_id", record.get("acquisition_id")) for record in _records(bundle, "acquisitions", "acquisition_events")}
    snapshot_ids = {record.get("snapshot_identity_id", record.get("snapshot_id")) for record in _records(bundle, "snapshots", "snapshot_identities")}
    content_ids = {record.get("content_identity_id", record.get("content_id")) for record in _records(bundle, "contents", "content_objects")}
    attempts = _index(_records(bundle, "attempt_history", "attempts"), "attempt_id", issues, "attempt_history")
    subject_ids = {record.get("subject_id") for record in _identity_records(bundle, "subjects")}
    if bundle.get("contract_version") == "2.0.0":
        subject_ids.update(record.get("candidate_id") for record in _identity_records(bundle, "candidates"))
        subject_ids.update(record.get("resource_id") for record in _identity_records(bundle, "resources"))
    acquisition_records = {record.get("acquisition_event_id", record.get("acquisition_id")): record for record in _records(bundle, "acquisitions", "acquisition_events")}
    snapshot_records = {record.get("snapshot_identity_id", record.get("snapshot_id")): record for record in _records(bundle, "snapshots", "snapshot_identities")}
    evidence_records = _index(_records(bundle, "evidence_references"), "evidence_reference_id", issues, "evidence_references")
    for index, observation in enumerate(_records(bundle, "observations")):
        _uuid_fields(observation, f"observations[{index}]", ("observation_id", "subject_ref", "origin_attempt_id"), issues)
        provenance = observation.get("provenance")
        if isinstance(provenance, Mapping):
            for field, values in (("source_identity_id", source_ids), ("acquisition_event_id", acquisition_ids), ("snapshot_identity_id", snapshot_ids), ("content_identity_id", content_ids)):
                if provenance.get(field) not in values:
                    _issue(issues, f"observations[{index}].provenance.{field}", "UNKNOWN_PROVENANCE", "observation provenance reference does not resolve")
            acquisition = acquisition_records.get(provenance.get("acquisition_event_id"))
            snapshot = snapshot_records.get(provenance.get("snapshot_identity_id"))
            if acquisition and acquisition.get("source_identity_id") != provenance.get("source_identity_id"):
                _issue(issues, f"observations[{index}].provenance", "PROVENANCE_CHAIN_MISMATCH", "acquisition source does not match observation source")
            if snapshot and snapshot.get("acquisition_event_id") != provenance.get("acquisition_event_id"):
                _issue(issues, f"observations[{index}].provenance", "PROVENANCE_CHAIN_MISMATCH", "snapshot acquisition does not match observation acquisition")
            if snapshot and snapshot.get("content_identity_id") != provenance.get("content_identity_id"):
                _issue(issues, f"observations[{index}].provenance", "PROVENANCE_CHAIN_MISMATCH", "snapshot content does not match observation content")
            locator = provenance.get("locator")
            allowed_locator_kinds = {"uri", "file_path", "json_pointer", "json_path", "line_range", "byte_range", "command_output_range", "provider_record"}
            if (not isinstance(locator, Mapping) or locator.get("kind") not in allowed_locator_kinds or not isinstance(locator.get("value"), str)):
                _issue(issues, f"observations[{index}].provenance.locator", "INVALID_SOURCE_LOCATOR", "observation requires a typed locator")
        if observation.get("subject_ref") is not None and observation.get("subject_ref") not in subject_ids:
            _issue(issues, f"observations[{index}].subject_ref", "UNKNOWN_SUBJECT", "observation subject does not resolve")
        refs = observation.get("evidence_refs", observation.get("evidence_references"))
        if not isinstance(refs, list) or not refs:
            _issue(issues, f"observations[{index}].evidence_refs", "MISSING_PROVENANCE", "observation requires at least one evidence reference")
        else:
            for ref_index, ref in enumerate(refs):
                ref_id = ref.get("snapshot_id") if isinstance(ref, Mapping) else ref
                if observation.get("evidence_references") is not None:
                    if ref_id not in evidence_references:
                        _issue(issues, f"observations[{index}].evidence_references[{ref_index}]", "UNKNOWN_EVIDENCE_REF", "observation evidence reference does not resolve")
                    elif isinstance(provenance, Mapping) and isinstance(evidence_records.get(ref_id), Mapping):
                        evidence = evidence_records[ref_id]
                        for field in ("source_identity_id", "acquisition_event_id", "snapshot_identity_id", "content_identity_id"):
                            if evidence.get(field) != provenance.get(field):
                                _issue(issues, f"observations[{index}].evidence_references[{ref_index}]", "PROVENANCE_CHAIN_MISMATCH", "evidence reference does not match observation provenance")
                elif ref_id not in evidence_ids and not (isinstance(ref, str) and ref.startswith("snapshot:")):
                    _issue(issues, f"observations[{index}].evidence_refs[{ref_index}]", "UNKNOWN_EVIDENCE_REF", "observation evidence reference does not resolve")
        has_subject = observation.get("subject_ref") is not None
        has_proposal = observation.get("subject_proposal") is not None
        if has_subject == has_proposal and "subject_ref" in observation:
            _issue(issues, f"observations[{index}]", "INVALID_SUBJECT_BINDING", "exactly one of subject_ref and subject_proposal is required")
        proposal = observation.get("subject_proposal")
        if isinstance(proposal, Mapping):
            if not is_uuid_v4(proposal.get("discovery_ref")):
                _issue(issues, f"observations[{index}].subject_proposal.discovery_ref", "INVALID_DISCOVERY_REF", "subject proposal requires a UUID_V4 discovery_ref")
            proposal_kind = proposal.get("subject_type", proposal.get("subject_kind"))
            if not isinstance(proposal_kind, str) or not isinstance(proposal.get("attributes"), Mapping):
                _issue(issues, f"observations[{index}].subject_proposal", "INVALID_SUBJECT_PROPOSAL", "subject proposal requires subject_type and attributes")
            if proposal.get("subject_ref") is not None or proposal.get("verified") is True or proposal.get("merged") is True:
                _issue(issues, f"observations[{index}].subject_proposal", "PROVIDER_ALLOCATED_IDENTITY", "provider proposals cannot merge or verify subject identities")
        attempt_id = observation.get("origin_attempt_id") or observation.get("attempt_id")
        if attempt_id is not None and attempt_id not in attempts:
            _issue(issues, f"observations[{index}].origin_attempt_id", "UNKNOWN_ATTEMPT", "observation attempt provenance does not resolve")
    return _result(issues)


def _attempt_is_publishable(attempt: Mapping[str, Any]) -> bool:
    status = str(attempt.get("status", attempt.get("state", ""))).upper()
    publication = attempt.get("fact_publication")
    if publication is None:
        return False
    publication = str(publication).upper()
    return status in {"SUCCESS", "PARTIAL", "COLLECTED", "COMPLETED", "AVAILABLE"} and publication == "ACCEPTED"


def _fact_value_type(value: Any) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "BOOLEAN"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return "NUMBER"
    if isinstance(value, str):
        return "STRING"
    if isinstance(value, Mapping):
        return "OBJECT"
    if isinstance(value, list):
        return "ARRAY"
    return type(value).__name__.upper()


def validate_fact_registry(bundle: Mapping[str, Any]) -> ValidationResult:
    issues: list[ValidationIssue] = []
    registry = bundle.get("fact_registry", {})
    predicate_container = registry.get("predicate_registry", {}) if isinstance(registry, Mapping) else {}
    predicate_values = predicate_container.get("predicates", {}) if isinstance(predicate_container, Mapping) else {}
    if isinstance(predicate_values, Mapping) and predicate_values:
        predicates = [dict(item, predicate=name) if isinstance(item, Mapping) else item for name, item in predicate_values.items()]
    else:
        predicates = registry.get("predicates", []) if isinstance(registry, Mapping) else []
    predicate_map: dict[Any, Mapping[str, Any]] = {}
    for index, item in enumerate(predicates):
        if not isinstance(item, Mapping):
            continue
        predicate = item.get("predicate", item.get("name"))
        if predicate in predicate_map:
            _issue(issues, f"fact_registry.predicates[{index}]", "DUPLICATE_PREDICATE", f"duplicate predicate: {predicate}")
        else:
            predicate_map[predicate] = item
    facts = _records(registry, "facts") if isinstance(registry, Mapping) else []
    if not facts:
        facts = _records(bundle, "facts")
    attempts = _index(_records(bundle, "attempt_history", "attempts"), "attempt_id", issues, "attempt_history")
    evidence_ids = set(_index(_records(bundle, "evidence_references"), "evidence_reference_id", issues, "evidence_references"))
    subjects = {item.get("subject_id", item.get("subject_ref")): item for item in _identity_records(bundle, "subjects") if isinstance(item, Mapping)}
    counts: dict[tuple[Any, Any], int] = {}
    for index, fact in enumerate(facts):
        predicate = fact.get("predicate")
        definition = predicate_map.get(predicate)
        if definition is None:
            _issue(issues, f"facts[{index}].predicate", "UNKNOWN_PREDICATE", "fact predicate is not in the Fact Registry")
        subject_ref = fact.get("subject") if isinstance(fact.get("subject"), Mapping) else None
        subject = (subject_ref or {}).get("identity_id") if subject_ref else fact.get("subject_ref", fact.get("subject_id"))
        if subject is None:
            _issue(issues, f"facts[{index}].subject_ref", "MISSING_SUBJECT", "fact requires a subject")
        elif subjects and subject not in subjects:
            _issue(issues, f"facts[{index}].subject_ref", "UNKNOWN_SUBJECT", "fact subject does not resolve")
        typed_value = fact.get("value") if isinstance(fact.get("value"), Mapping) else None
        value_type = fact.get("value_type", (typed_value or {}).get("value_type", _fact_value_type(fact.get("value"))))
        if "value" not in fact:
            _issue(issues, f"facts[{index}].value", "MISSING_VALUE", "fact requires a value")
        expected_types = definition.get("value_types", []) if definition else []
        if not expected_types and definition and definition.get("value_type"):
            expected_types = [str(definition["value_type"]).lower()]
        if expected_types and str(value_type).lower() not in {str(item).lower() for item in expected_types}:
            _issue(issues, f"facts[{index}].value", "VALUE_TYPE_MISMATCH", f"expected one of {expected_types}, got {value_type}")
        if definition and definition.get("required_provenance", True) and "verification" in fact and not fact.get("evidence_reference_ids"):
            _issue(issues, f"facts[{index}].evidence_reference_ids", "MISSING_PROVENANCE", "fact requires at least one evidence reference")
        expected_subject_type = definition.get("subject_type") if definition else None
        actual_subject_type = subjects.get(subject, {}).get("subject_kind", subjects.get(subject, {}).get("subject_type"))
        if expected_subject_type and actual_subject_type and str(actual_subject_type).upper() != str(expected_subject_type).upper():
            _issue(issues, f"facts[{index}].subject_ref", "SUBJECT_TYPE_MISMATCH", "fact subject type does not match predicate")
        attempt_id = fact.get("origin_attempt_id", fact.get("attempt_id"))
        if attempt_id is None or attempt_id not in attempts:
            _issue(issues, f"facts[{index}].origin_attempt_id", "UNKNOWN_ATTEMPT", "fact must identify its origin attempt")
        elif not _attempt_is_publishable(attempts[attempt_id]):
            _issue(issues, f"facts[{index}]", "UNPUBLISHABLE_FACT", "fact from failed, timed-out, superseded, or rejected attempt cannot be used")
        for ref_index, evidence_id in enumerate(fact.get("evidence_reference_ids", [])):
            if evidence_id not in evidence_ids:
                _issue(issues, f"facts[{index}].evidence_reference_ids[{ref_index}]", "UNKNOWN_EVIDENCE_REF", "fact evidence reference does not resolve")
        key = (subject, predicate)
        counts[key] = counts.get(key, 0) + 1
    for key, count in counts.items():
        definition = predicate_map.get(key[1])
        cardinality = str(definition.get("cardinality", "MANY" if definition else "MANY")).upper() if definition else "MANY"
        if definition and cardinality not in {"ONE", "EXACTLY_ONE", "OPTIONAL_ONE", "ZERO_OR_ONE", "MANY", "SET", "LIST"}:
            _issue(issues, f"fact_registry.predicates[{key[1]}].cardinality", "INVALID_CARDINALITY", "unsupported predicate cardinality")
        if cardinality in {"ONE", "EXACTLY_ONE", "OPTIONAL_ONE", "ZERO_OR_ONE"} and count > 1:
            _issue(issues, f"facts[{key[1]}]", "CARDINALITY_VIOLATION", f"{cardinality} predicate has {count} values for one subject")
    return _result(issues)


def validate_task_attempt_history(bundle: Mapping[str, Any]) -> ValidationResult:
    issues: list[ValidationIssue] = []
    tasks = _records(bundle, "task_history", "tasks")
    attempts = _records(bundle, "attempt_history", "attempts")
    task_map = _index(tasks, "task_id", issues, "task_history")
    attempt_map = _index(attempts, "attempt_id", issues, "attempt_history")
    collection_id = bundle.get("collection_id")
    request = bundle.get("request") if isinstance(bundle.get("request"), Mapping) else {}
    task_definitions = {item.get("task_definition_id"): item for item in request.get("task_definitions", []) if isinstance(item, Mapping)}
    for index, task in enumerate(tasks):
        _uuid_fields(task, f"task_history[{index}]", ("task_id",), issues)
        if collection_id is not None and task.get("collection_id") != collection_id:
            _issue(issues, f"task_history[{index}].collection_id", "TASK_COLLECTION_MISMATCH", "task belongs to another collection")
        if task_definitions and task.get("task_definition_id") not in task_definitions:
            _issue(issues, f"task_history[{index}].task_definition_id", "UNKNOWN_TASK_DEFINITION", "task must reference a request task definition")
        if request.get("request_id") is not None and task.get("request_id") != request.get("request_id"):
            _issue(issues, f"task_history[{index}].request_id", "TASK_REQUEST_MISMATCH", "task belongs to another request")
        subject_ids = {item.get("subject_id") for item in _identity_records(bundle, "subjects")}
        target_id = (task.get("target") or {}).get("identity_id") if isinstance(task.get("target"), Mapping) else None
        if target_id is not None and target_id not in subject_ids:
            _issue(issues, f"task_history[{index}].target", "UNKNOWN_SUBJECT", "task target does not resolve")
        for subject_index, subject_id in enumerate(task.get("subject_refs", [])):
            if subject_id not in subject_ids:
                _issue(issues, f"task_history[{index}].subject_refs[{subject_index}]", "UNKNOWN_SUBJECT", "task subject reference does not resolve")
        for attempt_index, attempt_id in enumerate(task.get("attempt_ids", [])):
            if attempt_id not in attempt_map:
                _issue(issues, f"task_history[{index}].attempt_ids[{attempt_index}]", "UNKNOWN_ATTEMPT", "task attempt history reference does not resolve")
    seen_sequences: set[tuple[Any, Any]] = set()
    for index, attempt in enumerate(attempts):
        _uuid_fields(attempt, f"attempt_history[{index}]", ("attempt_id", "task_id"), issues)
        if attempt.get("task_id") not in task_map:
            _issue(issues, f"attempt_history[{index}].task_id", "UNKNOWN_TASK", "attempt must reference an existing task")
        if "fact_publication" not in attempt:
            _issue(issues, f"attempt_history[{index}].fact_publication", "MISSING_PUBLICATION_STATE", "attempt must declare fact publication state")
        status = str(attempt.get("status", attempt.get("state", ""))).upper()
        if not status:
            _issue(issues, f"attempt_history[{index}].status", "MISSING_ATTEMPT_STATUS", "attempt must declare status")
        sequence = attempt.get("attempt_number", attempt.get("sequence", attempt.get("ordinal")))
        if sequence is not None:
            key = (attempt.get("task_id"), sequence)
            if key in seen_sequences:
                _issue(issues, f"attempt_history[{index}].sequence", "DUPLICATE_ATTEMPT_SEQUENCE", "attempt history sequence must be unique per task")
            seen_sequences.add(key)
        publication = str(attempt.get("fact_publication", "")).upper()
        if status in {"TIMEOUT", "SUPERSEDED"} and publication == "ACCEPTED":
            _issue(issues, f"attempt_history[{index}].fact_publication", "INVALID_PUBLICATION", "timed-out or superseded attempts cannot publish facts")
        if attempt.get("published") is True and publication != "ACCEPTED":
            _issue(issues, f"attempt_history[{index}].published", "INVALID_PUBLICATION", "only ACCEPTED attempts may be marked published")
        provider_result_ids = {item.get("provider_result_id") for item in _records(bundle, "provider_results")}
        if attempt.get("provider_result_id") is not None and attempt.get("provider_result_id") not in provider_result_ids:
            _issue(issues, f"attempt_history[{index}].provider_result_id", "UNKNOWN_PROVIDER_RESULT", "attempt provider result reference does not resolve")
    return _result(issues)


def validate_partial_result_publication(bundle: Mapping[str, Any]) -> ValidationResult:
    issues: list[ValidationIssue] = []
    attempts = _index(_records(bundle, "attempt_history", "attempts"), "attempt_id", issues, "attempt_history")
    for index, attempt in enumerate(attempts.values()):
        if str(attempt.get("status", attempt.get("state", ""))).upper() == "PARTIAL" and ("fact_publication" not in attempt or str(attempt["fact_publication"]).upper() not in {"ACCEPTED", "REJECTED"}):
            _issue(issues, f"attempt_history[{index}].fact_publication", "INVALID_PARTIAL_PUBLICATION", "PARTIAL attempts must explicitly accept or reject fact publication")
    return _result(issues)


def validate_timeout_and_superseded_rejection(bundle: Mapping[str, Any]) -> ValidationResult:
    issues: list[ValidationIssue] = []
    attempts = {item.get("attempt_id"): item for item in _records(bundle, "attempt_history", "attempts")}
    registry = bundle.get("fact_registry", {})
    facts = _records(registry, "facts") if isinstance(registry, Mapping) else []
    if not facts:
        facts = _records(bundle, "facts")
    for index, fact in enumerate(facts):
        attempt = attempts.get(fact.get("origin_attempt_id", fact.get("attempt_id")))
        if attempt and (str(attempt.get("status", attempt.get("state", ""))).upper() in {"TIMEOUT", "SUPERSEDED"} or str(attempt.get("fact_publication", "")).upper() == "SUPERSEDED"):
            _issue(issues, f"facts[{index}]", "REJECTED_LATE_RESULT", "late facts from timeout/superseded attempts are historical only")
    return _result(issues)


def validate_typed_prerequisites(bundle: Mapping[str, Any]) -> ValidationResult:
    issues: list[ValidationIssue] = []
    registry = bundle.get("fact_registry", {})
    facts = _records(registry, "facts") if isinstance(registry, Mapping) else []
    if not facts:
        facts = _records(bundle, "facts")
    subjects = {item.get("subject_id"): item for item in _identity_records(bundle, "subjects")}
    resource_records = {
        item.get("resource_id"): item
        for item in _identity_records(bundle, "resources")
        if item.get("resource_id") is not None
    }
    request = bundle.get("request") if isinstance(bundle.get("request"), Mapping) else {}
    definitions = {item.get("task_definition_id") for item in _records(request, "task_definitions")}
    attempts = _index(_records(bundle, "attempt_history", "attempts"), "attempt_id", issues, "attempts")
    usable = [fact for fact in facts if _attempt_is_publishable(attempts.get(fact.get("origin_attempt_id"), {}))]
    records_by_kind = (("tasks", _records(bundle, "tasks")), ("task_definitions", _records(request, "task_definitions")), ("request", [request] if request else []))
    for name, records in records_by_kind:
        for index, record in enumerate(records):
            prerequisites = record.get("prerequisites", [])
            for pre_index, prerequisite in enumerate(prerequisites):
                if not isinstance(prerequisite, Mapping):
                    _issue(issues, f"{name}[{index}].prerequisites[{pre_index}]", "INVALID_PREREQUISITE", "prerequisite must be an object")
                    continue
                kind = prerequisite.get("kind")
                if kind == "task":
                    if prerequisite.get("task_definition_id") not in definitions:
                        _issue(issues, f"{name}[{index}].prerequisites[{pre_index}]", "UNKNOWN_TASK_DEFINITION", "task prerequisite does not resolve")
                    continue
                if kind == "resource":
                    resource_id = prerequisite.get("resource_id")
                    resource_type = prerequisite.get("resource_type")
                    if "resource_id" not in prerequisite:
                        if not any(item.get("resource_type") == resource_type for item in resource_records.values()):
                            _issue(issues, f"{name}[{index}].prerequisites[{pre_index}]", "RESOURCE_TYPE_MISMATCH", "resource prerequisite type does not resolve")
                    elif resource_id not in resource_records:
                        _issue(issues, f"{name}[{index}].prerequisites[{pre_index}]", "UNKNOWN_RESOURCE", "resource prerequisite does not resolve")
                    elif resource_records[resource_id].get("resource_type") != resource_type:
                        _issue(issues, f"{name}[{index}].prerequisites[{pre_index}]", "RESOURCE_TYPE_MISMATCH", "resource prerequisite type does not match resource")
                    continue
                if kind == "capability":
                    if prerequisite.get("capability") not in set(bundle.get("capabilities", [])):
                        _issue(issues, f"{name}[{index}].prerequisites[{pre_index}]", "UNAVAILABLE_CAPABILITY", "capability prerequisite is not declared available")
                    continue
                if kind != "predicate":
                    _issue(issues, f"{name}[{index}].prerequisites[{pre_index}]", "INVALID_PREREQUISITE", "unsupported prerequisite kind")
                    continue
                matches = []
                for fact in usable:
                    subject = fact.get("subject") if isinstance(fact.get("subject"), Mapping) else {}
                    subject_id = subject.get("identity_id")
                    subject_record = subjects.get(subject_id, {})
                    if fact.get("predicate") == prerequisite.get("predicate") and (not prerequisite.get("subject_kind") or str(subject_record.get("subject_kind", "")).upper() == str(prerequisite["subject_kind"]).upper()):
                        matches.append(fact)
                expected = prerequisite.get("expected")
                operator = prerequisite.get("operator")
                if not matches:
                    _issue(issues, f"{name}[{index}].prerequisites[{pre_index}]", "UNSATISFIED_PREREQUISITE", "typed prerequisite has no published fact")
                    continue
                def satisfies(fact: Mapping[str, Any]) -> bool:
                    actual = fact.get("value")
                    if operator == "exists":
                        return True
                    if operator == "equals":
                        return actual == expected
                    if operator == "not_equals":
                        return actual != expected
                    actual_value = actual.get("value") if isinstance(actual, Mapping) else None
                    expected_value = expected.get("value") if isinstance(expected, Mapping) else None
                    if operator == "contains":
                        return expected_value in actual_value
                    if operator == "greater_than":
                        return actual_value > expected_value
                    if operator == "less_than":
                        return actual_value < expected_value
                    return False
                try:
                    satisfied = any(satisfies(fact) for fact in matches)
                except (TypeError, ValueError):
                    satisfied = False
                if not satisfied:
                    _issue(issues, f"{name}[{index}].prerequisites[{pre_index}]", "PREREQUISITE_VALUE_MISMATCH", "published facts do not satisfy prerequisite operator")
                fact = matches[0]
                required_verification = prerequisite.get("required_verification", {})
                verification = fact.get("verification", {})
                for dimension, required in required_verification.items():
                    if required == "PASSED" and verification.get(dimension) != "PASSED":
                        _issue(issues, f"{name}[{index}].prerequisites[{pre_index}]", "PREREQUISITE_VERIFICATION_MISMATCH", "fact verification does not satisfy prerequisite")
    return _result(issues)


def validate_request_scheduler_budget_alignment(bundle: Mapping[str, Any]) -> ValidationResult:
    issues: list[ValidationIssue] = []
    request = bundle.get("request", {})
    scheduler = bundle.get("scheduler", bundle.get("scheduler_budget", {}))
    if not isinstance(request, Mapping):
        return _result(issues)
    limits = request.get("limits", request.get("resource_limits", request))
    if not isinstance(limits, Mapping):
        return _result(issues)
    usage_pairs = {"max_tasks": "used_tasks", "max_candidates": "used_candidates", "max_candidate_expansions": "used_candidate_expansions", "max_network_requests": "used_network_requests", "max_download_bytes": "used_download_bytes", "max_snapshot_bytes": "used_snapshot_bytes"}
    for maximum, used_name in usage_pairs.items():
        if isinstance(limits.get(maximum), (int, float)) and isinstance(limits.get(used_name), (int, float)) and limits[used_name] > limits[maximum]:
            _issue(issues, f"request.limits.{used_name}", "BUDGET_EXCEEDED", f"used {limits[used_name]} exceeds limit {limits[maximum]}")
    if limits.get("exhausted_limits") and str(bundle.get("collection_status", "")).upper() not in {"PARTIAL", "FAILED"}:
        _issue(issues, "collection_status", "BUDGET_EXHAUSTED_REQUIRES_PARTIAL", "an exhausted collection budget requires PARTIAL or FAILED status")
    if not isinstance(scheduler, Mapping):
        return _result(issues)
    budget = scheduler.get("budget", scheduler)
    if not isinstance(budget, Mapping):
        return _result(issues)
    pairs = {
        "max_provider_timeout_seconds": (("max_provider_timeout_seconds",), ("max_provider_timeout_seconds", "task_timeout_seconds")),
        "max_parallelism": (("max_parallelism",), ("max_parallelism", "max_workers")),
        "max_retries_per_task": (("max_retries_per_task",), ("max_retries_per_task", "max_attempts")),
        "max_download_bytes": (("max_download_bytes",), ("max_download_bytes", "max_total_bytes")),
        "max_snapshot_bytes": (("max_snapshot_bytes",), ("max_snapshot_bytes", "max_snapshot_bytes")),
        "timeout_ms": (("timeout_ms", "per_task_timeout_ms"), ("task_timeout_ms", "timeout_ms", "per_task_timeout_ms")),
        "max_attempts": (("max_attempts", "attempt_limit"), ("max_attempts", "attempt_limit")),
        "max_concurrency": (("max_concurrency", "max_concurrent_tasks"), ("max_workers", "max_concurrency", "max_concurrent_tasks")),
        "max_bytes": (("max_bytes", "max_total_bytes"), ("max_bytes", "max_total_bytes")),
        "max_records": (("max_records", "max_total_records"), ("max_records", "max_total_records")),
        "max_tasks": (("max_tasks", "max_total_tasks"), ("max_tasks", "max_total_tasks")),
    }
    def first(mapping: Mapping[str, Any], names: tuple[str, ...]) -> Any:
        return next((mapping[name] for name in names if name in mapping), None)
    for request_key, (request_fields, scheduler_fields) in pairs.items():
        requested = first(limits, request_fields)
        allowed = first(budget, scheduler_fields)
        if isinstance(requested, (int, float)) and isinstance(allowed, (int, float)) and requested > allowed:
            _issue(issues, f"request.limits.{request_key}", "BUDGET_EXCEEDED", f"requested {requested} exceeds scheduler budget {allowed}")
    return _result(issues)


def validate_candidate_resource_identity(bundle: Mapping[str, Any]) -> ValidationResult:
    issues: list[ValidationIssue] = []
    resources = _identity_records(bundle, "resources")
    candidates = _identity_records(bundle, "candidates")
    resource_map = _index(resources, "resource_id", issues, "resources")
    _index(candidates, "candidate_id", issues, "candidates")
    for name, records, namespace, identity_keys in (("resources", resources, "resource", ("resource_key", "identity", "resource_identity")), ("candidates", candidates, "candidate", ("candidate_key", "identity", "candidate_identity"))):
        for index, record in enumerate(records):
            id_field = "resource_id" if name == "resources" else "candidate_id"
            _uuid_fields(record, f"{name}[{index}]", (id_field,), issues)
            identity = next((record[key] for key in identity_keys if isinstance(record.get(key), Mapping)), None)
            dedup = record.get("deduplication_key") or record.get("resource_key") or record.get("candidate_key")
            if dedup is None:
                _issue(issues, f"{name}[{index}].deduplication_key", "MISSING_DEDUPLICATION_KEY", "identity record requires a deterministic typed hash")
            else:
                if not is_typed_hash(dedup, namespace=namespace):
                    _issue(issues, f"{name}[{index}].deduplication_key", "INVALID_TYPED_HASH", f"must be a {namespace} typed SHA256")
                elif identity is not None and isinstance(dedup, str) and dedup != deterministic_typed_hash(identity, namespace=namespace):
                    _issue(issues, f"{name}[{index}].deduplication_key", "NONDETERMINISTIC_IDENTITY", "deduplication key does not match canonical identity")
                elif isinstance(dedup, Mapping):
                    import hashlib
                    if hashlib.sha256(dedup["canonical_form"].encode("utf-8")).hexdigest() != dedup["digest"].get("value"):
                        _issue(issues, f"{name}[{index}].deduplication_key.digest", "NONDETERMINISTIC_IDENTITY", "typed hash digest does not match canonical_form")
    candidate_map = _index(candidates, "candidate_id", issues, "candidates")
    for index, resource in enumerate(resources):
        candidate_ref = resource.get("candidate_id")
        if candidate_ref is not None and candidate_ref not in candidate_map:
            _issue(issues, f"resources[{index}].candidate_id", "UNKNOWN_CANDIDATE", "resource must reference an existing candidate")
    for index, candidate in enumerate(candidates):
        resource_ref = candidate.get("resource_ref")
        if resource_ref is not None and resource_ref not in resource_map:
            _issue(issues, f"candidates[{index}].resource_ref", "UNKNOWN_RESOURCE", "candidate must reference an existing resource")
    return _result(issues)


def validate_bundle_digest(bundle: Mapping[str, Any]) -> ValidationResult:
    issues: list[ValidationIssue] = []
    if "bundle_digest" not in bundle:
        _issue(issues, "bundle_digest", "MISSING_BUNDLE_DIGEST", "bundle_digest is required")
    else:
        value = bundle.get("bundle_digest")
        try:
            expected = bundle_digest_object(bundle) if isinstance(value, Mapping) else bundle_digest(bundle)
        except (TypeError, ValueError) as exc:
            _issue(issues, "bundle_digest", "INVALID_BUNDLE", str(exc))
        else:
            if value != expected:
                _issue(issues, "bundle_digest", "BUNDLE_DIGEST_MISMATCH", "bundle_digest does not cover the canonical bundle")
    return _result(issues)


def validate_provider_result_linkage(bundle: Mapping[str, Any]) -> ValidationResult:
    issues: list[ValidationIssue] = []
    tasks = _index(_records(bundle, "tasks"), "task_id", issues, "tasks")
    attempts = _index(_records(bundle, "attempts", "attempt_history"), "attempt_id", issues, "attempts")
    snapshots = {item.get("snapshot_identity_id", item.get("snapshot_id")) for item in _records(bundle, "snapshots", "snapshot_identities")}
    for index, result in enumerate(_records(bundle, "provider_results")):
        task_id = result.get("task_id")
        attempt_id = result.get("attempt_id")
        if task_id not in tasks:
            _issue(issues, f"provider_results[{index}].task_id", "UNKNOWN_TASK", "provider result task reference does not resolve")
        if attempt_id not in attempts:
            _issue(issues, f"provider_results[{index}].attempt_id", "UNKNOWN_ATTEMPT", "provider result attempt reference does not resolve")
        elif tasks and attempts[attempt_id].get("task_id") != task_id:
            _issue(issues, f"provider_results[{index}]", "TASK_ATTEMPT_MISMATCH", "provider result task and attempt do not match")
        for snapshot_index, snapshot_id in enumerate(result.get("raw_snapshot_ids", [])):
            if snapshot_id not in snapshots:
                _issue(issues, f"provider_results[{index}].raw_snapshot_ids[{snapshot_index}]", "UNKNOWN_SNAPSHOT", "provider result snapshot reference does not resolve")
        if attempt_id in attempts and attempts[attempt_id].get("provider_result_id") not in {None, result.get("provider_result_id")}:
            _issue(issues, f"provider_results[{index}].provider_result_id", "ATTEMPT_RESULT_MISMATCH", "attempt provider result reference does not match")
    return _result(issues)


def validate_deterministic_key_integrity(bundle: Mapping[str, Any]) -> ValidationResult:
    issues: list[ValidationIssue] = []
    groups = (("sources", "source_key"), ("contents", "content_key"), ("snapshots", "snapshot_key"), ("observations", "observation_key"), ("tasks", "deduplication_key"))
    registry = bundle.get("fact_registry") if isinstance(bundle.get("fact_registry"), Mapping) else {}
    records = [(name, key_name, _records(bundle, name)) for name, key_name in groups]
    records.append(("fact_registry.facts", "fact_key", _records(registry, "facts")))
    for name, key_name, values in records:
        for index, record in enumerate(values):
            key = record.get(key_name)
            if isinstance(key, Mapping) and isinstance(key.get("digest"), Mapping):
                import hashlib
                expected = hashlib.sha256(str(key.get("canonical_form", "")).encode("utf-8")).hexdigest()
                if expected != key["digest"].get("value"):
                    _issue(issues, f"{name}[{index}].{key_name}", "NONDETERMINISTIC_IDENTITY", "typed hash digest does not match canonical_form")
    return _result(issues)


def _validate_v2(bundle: Mapping[str, Any]) -> ValidationResult:
    from jsonschema import Draft202012Validator, FormatChecker

    definitions = json.loads((Path(__file__).resolve().parents[1] / "contracts/v2/definitions.schema.json").read_text())
    schema = {"$ref": "#/$defs/EvidenceBundle", "$defs": definitions["$defs"]}
    issues = [ValidationIssue(".".join(map(str, e.absolute_path)) or "$", "SCHEMA_V2", e.message)
              for e in Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(bundle)]
    if issues:
        return _result(issues)
    registry = bundle.get("fact_registry", {})
    relations = registry.get("relations", []) if isinstance(registry, Mapping) else []
    refs = {r.get("evidence_reference_id"): r for r in _records(bundle, "evidence_references")}
    acquisitions = {a.get("acquisition_event_id"): a for a in _records(bundle, "acquisitions")}
    attempts = {a.get("attempt_id"): a for a in _records(bundle, "attempts")}
    tasks = {t.get("task_id"): t for t in _records(bundle, "tasks")}
    identities = {s.get("subject_id"): s.get("subject_kind") for s in _identity_records(bundle, "subjects")}
    identities.update({s.get("candidate_id"): "candidate" for s in _identity_records(bundle, "candidates")})
    identities.update({s.get("resource_id"): "resource" for s in _identity_records(bundle, "resources")})
    matrix = {"finding.affects": ({"finding"}, {"component", "component_instance", "image"}),
              "candidate.corrects": ({"candidate"}, {"finding"}),
              "candidate.applies_to_image": ({"candidate"}, {"image"}),
              "candidate.compatible": ({"candidate"}, {"component", "component_instance", "resource", "image"}),
              "artifact.previously_used": ({"candidate", "resource"}, {"component_instance"}),
              "image.derived_from": ({"image"}, {"image"}),
              "image.supersedes": ({"image"}, {"image"})}
    states = {}
    for index, relation in enumerate(relations if isinstance(relations, list) else []):
        if not isinstance(relation, Mapping):
            continue
        path = f"fact_registry.relations[{index}]"
        subject, obj = relation.get("subject"), relation.get("object")
        if not isinstance(subject, Mapping) or not isinstance(obj, Mapping):
            continue
        allowed = matrix.get(relation.get("predicate"), (set(), set()))
        try:
            material = json.loads(relation["relation_key"]["canonical_form"])
        except (KeyError, TypeError, ValueError):
            material = None
        if material != {"predicate": relation.get("predicate"), "subject": subject, "object": obj}:
            _issue(issues, f"{path}.relation_key", "RELATION_KEY_MISMATCH", "relation key must bind predicate and endpoints")
        for n, endpoint, kinds in (("subject", subject, allowed[0]), ("object", obj, allowed[1])):
            if endpoint.get("identity_kind") not in kinds or identities.get(endpoint.get("identity_id")) != endpoint.get("identity_kind"):
                _issue(issues, f"{path}.{n}", "INVALID_RELATION_ENDPOINT", "endpoint kind or identity does not match predicate")
        attempt_id = relation.get("origin_attempt_id")
        attempt = attempts.get(attempt_id)
        task = tasks.get(attempt.get("task_id"), {}) if attempt else {}
        request = bundle.get("request", {})
        if (not attempt or not _attempt_is_publishable(attempt) or not isinstance(request, Mapping)
                or task.get("request_id") != request.get("request_id") or task.get("target") != request.get("target")):
            _issue(issues, f"{path}.origin_attempt_id", "INVALID_RELATION_ATTEMPT", "relation attempt must be publishable")
        provenance = relation.get("provenance") or {}
        acquisition = acquisitions.get(provenance.get("acquisition_event_id"), {}) if isinstance(provenance, Mapping) else {}
        if not acquisition or acquisition.get("source_identity_id") != provenance.get("source_identity_id"):
            _issue(issues, f"{path}.provenance", "INVALID_RELATION_PROVENANCE", "acquisition, source and attempt must match")
        evidence_refs = relation.get("evidence_reference_ids")
        for ref in evidence_refs if isinstance(evidence_refs, list) else []:
            evidence = refs.get(ref, {})
            if not evidence or any(evidence.get(k) != provenance.get(k) for k in ("source_identity_id", "acquisition_event_id")):
                _issue(issues, f"{path}.evidence_reference_ids", "INVALID_RELATION_REFERENCE", "reference must match relation provenance")
            if not any(o.get("origin_attempt_id") == attempt_id and ref in o.get("evidence_references", []) for o in _records(bundle, "observations")):
                _issue(issues, f"{path}.origin_attempt_id", "INVALID_RELATION_ATTEMPT", "reference must be evidenced by the same attempt")
        key = (relation.get("predicate"), subject.get("identity_id"), obj.get("identity_id"))
        verification = relation.get("verification")
        status = verification.get("status") if isinstance(verification, Mapping) else None
        states.setdefault(key, set()).add(status)
    for key, status in states.items():
        if "VERIFIED" in status and status & {"REJECTED", "CONFLICTING"}:
            _issue(issues, "fact_registry.relations", "CONFLICTING_RELATIONS", f"conflicting verification states for {key}")
    return _result(issues)


def validate_bundle(bundle: Mapping[str, Any]) -> ValidationResult:
    """Run all cross-record validators and return stable, path-addressed issues."""

    if not isinstance(bundle, Mapping):
        return ValidationResult((ValidationIssue("$", "INVALID_BUNDLE", "bundle must be an object"),))
    version = bundle.get("contract_version")
    request = bundle.get("request")
    if version not in {"1.0.0", "2.0.0"} or not isinstance(request, Mapping) or request.get("contract_version") != version:
        return ValidationResult((ValidationIssue("contract_version", "UNSUPPORTED_CONTRACT_VERSION", "bundle and request must use the same supported contract version"),))
    validators = (
        validate_bundle_digest,
        validate_source_acquisition_snapshot_content,
        validate_observation_provenance,
        validate_fact_registry,
        validate_task_attempt_history,
        validate_partial_result_publication,
        validate_timeout_and_superseded_rejection,
        validate_typed_prerequisites,
        validate_request_scheduler_budget_alignment,
        validate_candidate_resource_identity,
        validate_provider_result_linkage,
        validate_deterministic_key_integrity,
    )
    issues: list[ValidationIssue] = []
    if bundle.get("contract_version") == "2.0.0":
        issues.extend(_validate_v2(bundle).issues)
    for validator in validators:
        issues.extend(validator(bundle).issues)
    return _result(issues)


validate_cross_records = validate_bundle
