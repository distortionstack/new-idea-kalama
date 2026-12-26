"""Pure adaptation of imported package records into v1 component observations."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from copy import deepcopy
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from packageurl import PackageURL

from standalone_evidence_collector.identity import deterministic_identity_key
from standalone_evidence_collector.providers.context import ResourceLimitExceededError
from standalone_evidence_collector.serialization import canonical_bytes
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key, validate_uuid_v4


SUPPORTED_PREDICATES = (
    "component.ecosystem",
    "component.namespace",
    "component.name",
    "component.version",
    "component.purl",
    "component.location",
)
_PREDICATE_FIELDS = {predicate: predicate.split(".", 1)[1] for predicate in SUPPORTED_PREDICATES}
_IDENTITY_FIELDS = frozenset({"ecosystem", "namespace", "name", "version", "purl"})
_PROVENANCE_FIELDS = frozenset(
    {"source_identity_id", "acquisition_event_id", "snapshot_identity_id", "content_identity_id", "locator"}
)
_SENSITIVE_QUALIFIERS = frozenset(
    {"authorization", "cookie", "token", "access_token", "api_key", "apikey", "password", "passwd", "secret"}
)
_ECOSYSTEM_ALIASES = {
    "deb": "debian",
    "dpkg": "debian",
    "apk": "alpine",
    "rpm": "redhat",
    "jar": "maven",
}


class ComponentIdentityError(ValueError):
    """Base error for malformed imported component records."""


class UnsupportedPredicateError(ComponentIdentityError):
    """The work package requested a predicate outside this adapter's contract."""


class ComponentFieldConflictError(ComponentIdentityError):
    """Two sources supplied different values for one component field."""


class InvalidPurlError(ComponentIdentityError):
    """The component PURL is malformed or contains credential-bearing data."""


class DuplicateIdentityMaterialError(ComponentIdentityError):
    """A record contains duplicate identity material with incompatible values."""


class OriginAttemptMismatchError(ComponentIdentityError):
    """Imported provenance points at an attempt other than the current attempt."""


@dataclass(frozen=True, slots=True)
class ComponentIdentity:
    """Identity material and the registry key a later binder must use."""

    identity_kind: str
    material: Mapping[str, Any]
    identity_key: Mapping[str, Any]
    subject_ref: str | None = None
    subject_proposal: Mapping[str, Any] | None = None

    def to_record(self) -> dict[str, Any]:
        value = {
            "identity_kind": self.identity_kind,
            "identity_material": deepcopy(dict(self.material)),
            "identity_key": deepcopy(dict(self.identity_key)),
        }
        if self.subject_ref is not None:
            value["subject_ref"] = self.subject_ref
        if self.subject_proposal is not None:
            value["subject_proposal"] = deepcopy(dict(self.subject_proposal))
        return value


@dataclass(frozen=True, slots=True)
class ComponentIdentityAdaptation:
    """The adapter result, including identity plans not carried by ObservationBatch."""

    identities: tuple[ComponentIdentity, ...]
    observations: tuple[Mapping[str, Any], ...]
    raw_snapshot_ids: tuple[str, ...]


def _deterministic_uuid(seed_type: str, value: Any) -> str:
    """Return a stable UUID-shaped v4 value from a typed canonical seed."""

    digest = bytearray(hashlib.sha256(canonical_bytes({"seed_type": seed_type, "value": value})).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(digest)))


def _non_empty_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise ComponentIdentityError(f"{field} must be a non-empty string")
    return value


def _merge_field(target: dict[str, Any], field: str, value: Any, source: str) -> None:
    if value is None:
        return
    if field not in _IDENTITY_FIELDS:
        raise DuplicateIdentityMaterialError(f"unsupported component identity field: {field}")
    value = _non_empty_string(value, f"{source}.{field}")
    if field in target and target[field] != value:
        raise ComponentFieldConflictError(f"component identity conflicts for field: {field}")
    target[field] = value


def _merge_mapping(target: dict[str, Any], value: Any, source: str) -> None:
    if value is None:
        return
    if not isinstance(value, Mapping):
        raise ComponentIdentityError(f"{source} must be a mapping")
    for field, item in value.items():
        _merge_field(target, field, item, source)


def _normalize_ecosystem(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    normalized = value.strip().casefold()
    return _ECOSYSTEM_ALIASES.get(normalized, normalized)


def _parse_purl(identity: dict[str, Any]) -> None:
    purl = identity.get("purl")
    if purl is None:
        return
    try:
        parsed = PackageURL.from_string(purl)
    except (TypeError, ValueError) as exc:
        raise InvalidPurlError("component purl is invalid") from exc
    for key in parsed.qualifiers:
        if key.casefold().replace("-", "_") in _SENSITIVE_QUALIFIERS:
            raise InvalidPurlError("component purl contains credential-bearing qualifiers")
    canonical_purl = parsed.to_string()
    identity["purl"] = canonical_purl
    expected = {
        "ecosystem": _normalize_ecosystem(parsed.type),
        "namespace": parsed.namespace,
        "name": parsed.name,
        "version": parsed.version,
    }
    for field, expected_value in expected.items():
        if expected_value is None:
            continue
        if field == "ecosystem":
            if field in identity and _normalize_ecosystem(identity[field]) != expected_value:
                raise ComponentFieldConflictError(f"component purl conflicts for field: {field}")
            identity[field] = expected_value
            continue
        if field in identity and identity[field] != expected_value:
            raise ComponentFieldConflictError(f"component purl conflicts for field: {field}")
        identity[field] = expected_value


def _identity_material(record: Mapping[str, Any]) -> tuple[dict[str, Any], str | None]:
    identity: dict[str, Any] = {}
    _merge_mapping(identity, record.get("identity"), "identity")
    _merge_mapping(identity, record.get("identity_material"), "identity_material")
    component = record.get("component")
    if component is not None:
        if not isinstance(component, Mapping):
            raise ComponentIdentityError("component must be a mapping")
        _merge_mapping(identity, {field: value for field, value in component.items() if field != "location"}, "component")
    for field in _IDENTITY_FIELDS:
        if field in record:
            _merge_field(identity, field, record[field], "record")
    _parse_purl(identity)
    if "ecosystem" in identity:
        identity["ecosystem"] = _normalize_ecosystem(identity["ecosystem"])
    if not identity.get("name"):
        raise ComponentIdentityError("component requires name or a PURL containing a name")

    location = record.get("location")
    if isinstance(component, Mapping) and "location" in component:
        component_location = component["location"]
        if location is not None and location != component_location:
            raise ComponentFieldConflictError("component identity conflicts for field: location")
        location = component_location
    if location is not None:
        location = _non_empty_string(location, "location")
    return identity, location


def _subject_ref(record: Mapping[str, Any], *names: str) -> str | None:
    for name in names:
        value = record.get(name)
        if value is not None:
            validate_uuid_v4(value, field=name)
            return value
    return None


def _proposal(subject_kind: str, attributes: Mapping[str, Any], *, seed: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "discovery_ref": _deterministic_uuid("component.identity.proposal", {"kind": subject_kind, **dict(seed)}),
        "subject_kind": subject_kind,
        "attributes": deepcopy(dict(attributes)),
    }


def _identity_key(subject_kind: str, material: Mapping[str, Any]) -> dict[str, Any]:
    return deterministic_identity_key({"kind": subject_kind, **dict(material)}, key_type="candidate")


def _provenance(record: Mapping[str, Any], defaults: Mapping[str, Any] | None) -> dict[str, Any]:
    value: dict[str, Any] = {}
    if defaults is not None:
        if not isinstance(defaults, Mapping):
            raise ComponentIdentityError("provenance defaults must be a mapping")
        value.update(deepcopy(dict(defaults)))
    supplied = record.get("provenance")
    if supplied is not None:
        if not isinstance(supplied, Mapping):
            raise ComponentIdentityError("provenance must be a mapping")
        for field, item in supplied.items():
            if field in value and value[field] != item:
                raise ComponentFieldConflictError(f"provenance conflicts for field: {field}")
            value[field] = deepcopy(item)
    for field in _PROVENANCE_FIELDS:
        if field in record:
            if field in value and value[field] != record[field]:
                raise ComponentFieldConflictError(f"provenance conflicts for field: {field}")
            value[field] = deepcopy(record[field])
    unsupported = sorted(set(value) - _PROVENANCE_FIELDS)
    if unsupported:
        raise ComponentIdentityError(f"unsupported provenance fields: {unsupported}")
    missing = sorted(_PROVENANCE_FIELDS - value.keys())
    if missing:
        raise ComponentIdentityError(f"provenance is missing {missing[0]}")
    for field in _PROVENANCE_FIELDS - {"locator"}:
        validate_uuid_v4(value[field], field=f"provenance.{field}")
    if not isinstance(value["locator"], Mapping):
        raise ComponentIdentityError("provenance.locator must be a mapping")
    return value


def _bounded_sequence(value: Any, field: str) -> tuple[Any, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise ComponentIdentityError(f"{field} must be a bounded list or tuple")
    result = tuple(value)
    if any(not isinstance(item, str) or not item for item in result) and field == "requested_predicates":
        raise ComponentIdentityError(f"{field} must contain non-empty strings")
    return result


def _evidence_references(record: Mapping[str, Any], defaults: Iterable[str] | None) -> tuple[str, ...]:
    value = record.get("evidence_references", record.get("evidence_reference_ids", defaults))
    if value is None:
        raise ComponentIdentityError("evidence_references must be a non-empty sequence")
    result = _bounded_sequence(value, "evidence_references")
    if not result or len(result) != len(set(result)):
        raise ComponentIdentityError("evidence_references must be unique and non-empty")
    for index, item in enumerate(result):
        validate_uuid_v4(item, field=f"evidence_references[{index}]")
    return result


def _observation(
    predicate: str,
    value: str,
    *,
    value_type: str,
    subject_ref: str | None,
    subject_proposal: Mapping[str, Any] | None,
    subject_token: str,
    observed_at: str,
    attempt_id: str,
    provenance: Mapping[str, Any],
    evidence_references: tuple[str, ...],
    observation_id: str,
) -> dict[str, Any]:
    observation = {
        "observation_id": observation_id,
        "observation_key": deterministic_hash_key(
            {"predicate": predicate, "subject": subject_token}, key_type="observation"
        ),
        "predicate": predicate,
        "value": {"value_type": value_type, "value": value},
        "status": "OBSERVED",
        "observed_at": observed_at,
        "origin_attempt_id": attempt_id,
        "provenance": deepcopy(dict(provenance)),
        "evidence_references": list(evidence_references),
    }
    if subject_ref is not None:
        observation["subject_ref"] = subject_ref
    else:
        observation["subject_proposal"] = deepcopy(dict(subject_proposal or {}))
    return observation


class ComponentIdentityAdapter:
    """Adapt imported records without registering, merging, or mutating identities."""

    supported_predicates = SUPPORTED_PREDICATES

    def adapt(
        self,
        records: Iterable[Mapping[str, Any]],
        *,
        requested_predicates: Iterable[str] = SUPPORTED_PREDICATES,
        attempt_id: str,
        provenance: Mapping[str, Any] | None = None,
        evidence_references: Iterable[str] | None = None,
        observed_at: str | None = None,
        raw_snapshot_ids: Iterable[str] | None = None,
        max_records: int | None = None,
        max_observations: int | None = None,
        seed_context: Mapping[str, Any] | None = None,
    ) -> ComponentIdentityAdaptation:
        validate_uuid_v4(attempt_id, field="attempt_id")
        predicates = _bounded_sequence(requested_predicates, "requested_predicates")
        if len(predicates) != len(set(predicates)):
            raise UnsupportedPredicateError("requested predicates must not contain duplicates")
        unsupported = sorted(set(predicates) - set(SUPPORTED_PREDICATES))
        if unsupported:
            raise UnsupportedPredicateError(f"unsupported predicates: {unsupported}")
        if not predicates:
            raise UnsupportedPredicateError("at least one component predicate is required")
        if observed_at is not None and (not isinstance(observed_at, str) or not observed_at):
            raise ComponentIdentityError("observed_at must be a non-empty timestamp")
        if max_records is not None and (not isinstance(max_records, int) or max_records < 0):
            raise ComponentIdentityError("max_records must be a non-negative integer")
        if max_observations is not None and (not isinstance(max_observations, int) or max_observations < 0):
            raise ComponentIdentityError("max_observations must be a non-negative integer")
        if seed_context is not None and not isinstance(seed_context, Mapping):
            raise ComponentIdentityError("seed_context must be a mapping")
        if raw_snapshot_ids is not None:
            raw_snapshot_ids = _bounded_sequence(raw_snapshot_ids, "raw_snapshot_ids")

        if not isinstance(records, (list, tuple)):
            raise ComponentIdentityError("records must be a bounded list or tuple")
        record_count = len(records)
        if max_records is not None and record_count > max_records:
            raise ResourceLimitExceededError("component records limit exceeded")
        possible_observations = record_count * len(predicates)
        if max_observations is not None and possible_observations > max_observations:
            raise ResourceLimitExceededError("component observations limit exceeded")
        seed_context = dict(seed_context or {})

        identities: list[ComponentIdentity] = []
        observations: list[Mapping[str, Any]] = []
        snapshot_ids: list[str] = []
        for index, record in enumerate(records):
            if not isinstance(record, Mapping):
                raise ComponentIdentityError(f"records[{index}] must be a mapping")
            identity, location = _identity_material(record)
            component_ref = _subject_ref(record, "component_subject_id", "component_id", "subject_ref")
            component_key = _identity_key("component", identity)
            component_proposal = None if component_ref else _proposal(
                "component",
                identity,
                seed={"attempt_id": attempt_id, "record_index": index, "material": identity, **seed_context},
            )
            identities.append(ComponentIdentity("component", identity, component_key, component_ref, component_proposal))

            instance_ref = _subject_ref(record, "component_instance_subject_id", "component_instance_id")
            instance_proposal = None
            instance_key = None
            if location is not None:
                instance_material = {"component": identity, "location": location}
                instance_key = _identity_key("component_instance", instance_material)
                instance_proposal = None if instance_ref else _proposal(
                    "component_instance",
                    instance_material,
                    seed={"attempt_id": attempt_id, "record_index": index, "material": instance_material, **seed_context},
                )
                identities.append(
                    ComponentIdentity("component_instance", instance_material, instance_key, instance_ref, instance_proposal)
                )

            current_provenance = _provenance(record, provenance)
            current_evidence = _evidence_references(record, evidence_references)
            current_observed_at = record.get("observed_at", observed_at)
            if not isinstance(current_observed_at, str) or not current_observed_at:
                raise ComponentIdentityError("observed_at is required")
            origin_attempt = record.get("origin_attempt_id")
            if origin_attempt is not None and origin_attempt != attempt_id:
                raise OriginAttemptMismatchError("record origin_attempt_id does not match attempt_id")

            if "snapshot_identity_id" in current_provenance and current_provenance["snapshot_identity_id"] not in snapshot_ids:
                snapshot_ids.append(current_provenance["snapshot_identity_id"])
            if raw_snapshot_ids is not None and index == 0:
                snapshot_ids.extend(item for item in raw_snapshot_ids if item not in snapshot_ids)

            for predicate in predicates:
                field = _PREDICATE_FIELDS[predicate]
                if field == "location":
                    field_value = location
                    target_ref = instance_ref
                    target_proposal = instance_proposal
                    target_key = instance_key
                else:
                    field_value = identity.get(field)
                    target_ref = component_ref
                    target_proposal = component_proposal
                    target_key = component_key
                if field_value is None:
                    continue
                value_type = "version" if field == "version" else "string"
                token = target_ref or target_proposal["discovery_ref"]
                observation_id = _deterministic_uuid(
                    "component.identity.observation",
                    {
                        "attempt_id": attempt_id,
                        "record_index": index,
                        "predicate": predicate,
                        "subject": token,
                        "value": field_value,
                        "provenance": current_provenance,
                        **seed_context,
                    },
                )
                observations.append(
                    _observation(
                        predicate,
                        field_value,
                        value_type=value_type,
                        subject_ref=target_ref,
                        subject_proposal=target_proposal,
                        subject_token=token,
                        observed_at=current_observed_at,
                        attempt_id=attempt_id,
                        provenance=current_provenance,
                        evidence_references=current_evidence,
                        observation_id=observation_id,
                    )
                )

        if raw_snapshot_ids is not None and not snapshot_ids:
            snapshot_ids.extend(raw_snapshot_ids)
        for index, snapshot_id in enumerate(snapshot_ids):
            validate_uuid_v4(snapshot_id, field=f"raw_snapshot_ids[{index}]")
        return ComponentIdentityAdaptation(tuple(identities), tuple(observations), tuple(dict.fromkeys(snapshot_ids)))

    convert = adapt


def records_from_inputs(inputs: Mapping[str, Any], *, max_records: int | None = None) -> tuple[Mapping[str, Any], ...]:
    """Read the accepted imported-record containers without touching storage."""

    if not isinstance(inputs, Mapping):
        raise ComponentIdentityError("provider inputs must be a mapping")
    for key in ("components", "records", "packages"):
        if key in inputs:
            value = inputs[key]
            if isinstance(value, Mapping):
                value = (value,)
            records = _bounded_sequence(value, f"inputs.{key}")
            if max_records is not None and len(records) > max_records:
                raise ResourceLimitExceededError("component records limit exceeded")
            return records
    raise ComponentIdentityError("provider inputs require components, records, or packages")


__all__ = [
    "ComponentFieldConflictError",
    "ComponentIdentity",
    "ComponentIdentityAdaptation",
    "ComponentIdentityAdapter",
    "ComponentIdentityError",
    "DuplicateIdentityMaterialError",
    "InvalidPurlError",
    "OriginAttemptMismatchError",
    "SUPPORTED_PREDICATES",
    "UnsupportedPredicateError",
    "_deterministic_uuid",
    "records_from_inputs",
]
