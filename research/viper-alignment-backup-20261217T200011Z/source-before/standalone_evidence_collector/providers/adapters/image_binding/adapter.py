"""Pure, read-only binding of Trivy image observations to identity subjects."""

from __future__ import annotations

import json
import hashlib
from copy import deepcopy
from typing import Any, Mapping
from uuid import UUID

from standalone_evidence_collector.identity import UnknownIdentityError, image_identity_fields
from standalone_evidence_collector.providers.normalization import normalize_observation
from standalone_evidence_collector.serialization.canonical import canonical_bytes
from standalone_evidence_collector.validation.identifiers import deterministic_hash_key, validate_uuid_v4


REFERENCE_PREDICATE = "target.image.reference"
DIGEST_PREDICATE = "target.image.digest"
IMAGE_PREDICATES = frozenset({REFERENCE_PREDICATE, DIGEST_PREDICATE})
TRIVY_ARTIFACT_ID = "trivy_artifact_id"
LOCAL_IMAGE_ID = "local_image_id"
REGISTRY_MANIFEST_DIGEST = "registry_manifest_digest"
REGISTRY_INDEX_DIGEST = "registry_index_digest"
GENERIC_DIGEST = "digest"

_IMAGE_IDENTITY_ALIASES = {
    TRIVY_ARTIFACT_ID: TRIVY_ARTIFACT_ID,
    "TRIVY_ARTIFACT_ID": TRIVY_ARTIFACT_ID,
    "artifact_id": TRIVY_ARTIFACT_ID,
    "artifactid": TRIVY_ARTIFACT_ID,
    LOCAL_IMAGE_ID: LOCAL_IMAGE_ID,
    "LOCAL_IMAGE_ID": LOCAL_IMAGE_ID,
    "image_id": LOCAL_IMAGE_ID,
    REGISTRY_MANIFEST_DIGEST: REGISTRY_MANIFEST_DIGEST,
    "REGISTRY_MANIFEST_DIGEST": REGISTRY_MANIFEST_DIGEST,
    "manifest_digest": REGISTRY_MANIFEST_DIGEST,
    REGISTRY_INDEX_DIGEST: REGISTRY_INDEX_DIGEST,
    "REGISTRY_INDEX_DIGEST": REGISTRY_INDEX_DIGEST,
    "index_digest": REGISTRY_INDEX_DIGEST,
    GENERIC_DIGEST: GENERIC_DIGEST,
    "DIGEST": GENERIC_DIGEST,
}


class ImageBindingError(ValueError):
    """A deterministic image binding decision that cannot be published."""

    code = "IMAGE_BINDING_ERROR"

    def __init__(self, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.details = dict(details or {})


class UnknownTargetError(ImageBindingError):
    code = "UNKNOWN_TARGET"


class AmbiguousImageBindingError(ImageBindingError):
    code = "AMBIGUOUS_BINDING"


class ConflictingImageDigestError(ImageBindingError):
    code = "CONFLICTING_DIGEST"


class MalformedProvenanceError(ImageBindingError):
    code = "MALFORMED_PROVENANCE"


class InputSequenceLimitError(ImageBindingError):
    code = "INPUT_LIMIT_EXCEEDED"


def _deterministic_uuid(kind: str, seed: Mapping[str, Any]) -> str:
    """Derive a stable UUID_V4-shaped identifier from a typed canonical seed."""

    digest = bytearray(hashlib.sha256(canonical_bytes({"id_kind": kind, "seed": dict(seed)})).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    return str(UUID(bytes=bytes(digest)))


def _non_empty(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise ImageBindingError(f"{field} must be a non-empty string", details={"field": field})
    return value


def _digest_text(value: Any) -> str:
    if isinstance(value, Mapping):
        if value.get("value_type") == "digest":
            value = value.get("value")
        if isinstance(value, Mapping):
            if value.get("algorithm") != "sha256" or value.get("encoding") != "hex":
                raise ImageBindingError("image digest must be a sha256 hex digest", details={"field": "digest"})
            value = value.get("value")
    if not isinstance(value, str):
        raise ImageBindingError("image digest must be a string or typed digest", details={"field": "digest"})
    digest = value.lower()
    if digest.startswith("sha256:"):
        digest = digest[7:]
    if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
        raise ImageBindingError("image digest must be a sha256 digest", details={"field": "digest"})
    return f"sha256:{digest}"


def _typed_digest(value: Any) -> dict[str, str]:
    return {"algorithm": "sha256", "encoding": "hex", "value": _digest_text(value).split(":", 1)[1]}


def _image_identity_field(item: Mapping[str, Any]) -> str:
    """Classify a digest only when its source explicitly identifies the kind."""

    for source in (item, item.get("value") if isinstance(item.get("value"), Mapping) else {}):
        for name in ("identity_kind", "image_identity_kind", "digest_kind"):
            value = source.get(name)
            if value is not None:
                try:
                    return _IMAGE_IDENTITY_ALIASES[value]
                except (KeyError, TypeError) as exc:
                    raise ImageBindingError("unsupported image identity kind", details={"identity_kind": value}) from exc
    locator = item.get("provenance", {}).get("locator", {})
    locator_value = locator.get("value") if isinstance(locator, Mapping) else None
    if isinstance(locator_value, str) and (
        locator_value == "/ArtifactID" or locator_value.endswith("/ArtifactID")
    ):
        return TRIVY_ARTIFACT_ID
    return GENERIC_DIGEST


def _provenance(observation: Mapping[str, Any]) -> dict[str, Any]:
    value = observation.get("provenance")
    if value is None:
        value = {
            key: observation[key]
            for key in ("source_identity_id", "acquisition_event_id", "snapshot_identity_id", "content_identity_id", "locator")
            if key in observation
        }
    if not isinstance(value, Mapping):
        raise MalformedProvenanceError("observation provenance must be a mapping")
    result = deepcopy(dict(value))
    required = ("source_identity_id", "acquisition_event_id", "snapshot_identity_id", "content_identity_id", "locator")
    missing = [key for key in required if key not in result]
    if missing:
        raise MalformedProvenanceError(
            f"observation provenance is missing {missing[0]}", details={"field": missing[0]}
        )
    for key in required[:-1]:
        try:
            validate_uuid_v4(result[key], field=f"provenance.{key}")
        except ValueError as exc:
            raise MalformedProvenanceError(str(exc), details={"field": f"provenance.{key}"}) from exc
    locator = result["locator"]
    if not isinstance(locator, Mapping) or not isinstance(locator.get("kind"), str) or not locator.get("kind"):
        raise MalformedProvenanceError("observation locator is malformed", details={"field": "provenance.locator"})
    if not isinstance(locator.get("value"), str) or not locator["value"]:
        raise MalformedProvenanceError("observation locator is malformed", details={"field": "provenance.locator.value"})
    if locator["kind"] in {"line_range", "byte_range", "command_output_range"}:
        if not isinstance(locator.get("start"), int) or not isinstance(locator.get("end"), int):
            raise MalformedProvenanceError("range locator requires start and end", details={"field": "provenance.locator"})
    return result


def _subject_identity(subject: Mapping[str, Any]) -> Mapping[str, Any]:
    identity_key = subject.get("identity_key")
    if not isinstance(identity_key, Mapping):
        return {}
    try:
        decoded = json.loads(identity_key.get("canonical_form", ""))
    except (TypeError, ValueError):
        return {}
    return decoded if isinstance(decoded, Mapping) else {}


def _subject_value(subject: Mapping[str, Any], *names: str) -> Any:
    attributes = subject.get("attributes")
    identity = _subject_identity(subject)
    for source in (attributes, identity, subject):
        if isinstance(source, Mapping):
            for name in names:
                if source.get(name) is not None:
                    return source[name]
    if isinstance(subject.get("display_name"), str):
        return subject["display_name"]
    return None


class ImageBindingAdapter:
    """Bind observations without registering, merging, or mutating identities."""

    def bind_observations(
        self,
        context: Any,
        work_package: Any,
        observations: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...] | None = None,
    ) -> tuple[dict[str, Any], ...]:
        inputs = work_package.inputs
        if observations is not None:
            raw = observations
            sequence_name = "observations"
        else:
            sequence_name = next((name for name in ("observations", "trivy_observations", "records") if name in inputs), "observations")
            raw = inputs.get(sequence_name, ())
        if not isinstance(raw, (list, tuple)) or not raw:
            raise ImageBindingError("Trivy image observations are required", details={"field": sequence_name})
        limit = work_package.limits.max_candidates
        if len(raw) > limit:
            raise InputSequenceLimitError(
                "Trivy image observation sequence exceeds max_candidates",
                details={"field": sequence_name, "limit": limit, "received": len(raw)},
            )
        source = [self._prepare_observation(item) for item in raw]
        values = self._image_values(source)
        subject = self._resolve_subject(context, inputs, values.get(REFERENCE_PREDICATE), values)
        proposal = None
        subject_ref = None
        if subject is None:
            proposal_subject_kind = inputs.get("proposal_subject_kind", "target")
            if proposal_subject_kind not in {"target", "image"}:
                raise ImageBindingError("proposal subject must be a target or image", details={"subject_kind": proposal_subject_kind})
            proposal = {
                "discovery_ref": _deterministic_uuid(
                    "image-binding-proposal",
                    {
                        "request_id": work_package.request_id,
                        "task_id": work_package.task_id,
                        "attempt_id": work_package.attempt_id,
                        "reference": values.get(REFERENCE_PREDICATE),
                        "identities": values.get("identities", {}),
                        "subject_kind": proposal_subject_kind,
                    },
                ),
                "subject_kind": proposal_subject_kind,
                "attributes": {"reference": values.get(REFERENCE_PREDICATE)},
            }
            proposal["attributes"].update(values.get("identities", {}))
        else:
            subject_ref = subject["subject_id"]
            self._check_subject(subject, values)
        output = []
        for item in source:
            predicate = item["predicate"]
            key_material = {
                "predicate": predicate,
                "subject": subject_ref or proposal["discovery_ref"],
                "identity_kind": item.get("_image_identity_field"),
            }
            record = {
                "observation_id": item.get("observation_id") or _deterministic_uuid(
                    "image-binding-observation",
                    {
                        "request_id": work_package.request_id,
                        "task_id": work_package.task_id,
                        "attempt_id": work_package.attempt_id,
                        "subject": subject_ref or proposal["discovery_ref"],
                        "observation": item,
                    },
                ),
                "observation_key": deterministic_hash_key(key_material, key_type="observation"),
                "predicate": predicate,
                "value": item["value"],
                "status": item.get("status", "OBSERVED"),
                "observed_at": item["observed_at"],
                "origin_attempt_id": work_package.attempt_id,
                "provenance": item["provenance"],
                "evidence_references": list(item["evidence_references"]),
            }
            if subject_ref is not None:
                record["subject_ref"] = subject_ref
            else:
                record["subject_proposal"] = deepcopy(proposal)
            output.append(normalize_observation(
                record,
                task_id=work_package.task_id,
                attempt_id=work_package.attempt_id,
                requested_predicates=work_package.requested_predicates,
            ))
        return tuple(output)

    def _prepare_observation(self, value: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(value, Mapping):
            raise ImageBindingError("Trivy observation must be a mapping")
        item = deepcopy(dict(value))
        predicate = item.get("predicate")
        if predicate not in IMAGE_PREDICATES:
            raise ImageBindingError("unsupported image binding predicate", details={"predicate": predicate})
        item["predicate"] = predicate
        item["provenance"] = _provenance(item)
        evidence = item.get("evidence_references")
        if not isinstance(evidence, (list, tuple)) or not evidence:
            raise MalformedProvenanceError("observation evidence_references are required")
        for reference in evidence:
            try:
                validate_uuid_v4(reference, field="evidence_references")
            except ValueError as exc:
                raise MalformedProvenanceError(str(exc), details={"field": "evidence_references"}) from exc
        if "observed_at" not in item:
            raise ImageBindingError("observation observed_at is required", details={"field": "observed_at"})
        if "value" not in item:
            raise ImageBindingError("observation value is required", details={"field": "value"})
        if predicate == REFERENCE_PREDICATE:
            reference = item["value"].get("value") if isinstance(item["value"], Mapping) else item["value"]
            item["value"] = {"value_type": "string", "value": _non_empty(reference, "image reference")}
        else:
            identity_field = _image_identity_field(item)
            digest = item["value"].get("value") if isinstance(item["value"], Mapping) and item["value"].get("value_type") == "digest" else item["value"]
            item["value"] = {"value_type": "digest", "value": _typed_digest(digest)}
            item["_image_identity_field"] = identity_field
        item["evidence_references"] = list(evidence)
        return item

    @staticmethod
    def _image_values(observations: list[Mapping[str, Any]]) -> dict[str, Any]:
        values: dict[str, Any] = {"identities": {}}
        for item in observations:
            predicate = item["predicate"]
            current = item["value"]["value"]
            if predicate == DIGEST_PREDICATE:
                current = _digest_text(current)
            elif predicate == REFERENCE_PREDICATE:
                current = _non_empty(current, "image reference")
            if predicate == DIGEST_PREDICATE:
                identity_field = item.get("_image_identity_field", GENERIC_DIGEST)
                identities = values["identities"]
                if identity_field in identities and identities[identity_field] != current:
                    raise ConflictingImageDigestError(
                        "Trivy image digest observations conflict",
                        details={"predicate": predicate, "identity_kind": identity_field},
                    )
                identities[identity_field] = current
                continue
            if predicate in values and values[predicate] != current:
                if predicate == DIGEST_PREDICATE:
                    raise ConflictingImageDigestError("Trivy image digest observations conflict", details={"predicate": predicate})
                raise ImageBindingError("Trivy image reference observations conflict", details={"predicate": predicate})
            values[predicate] = current
        return values

    def _resolve_subject(
        self,
        context: Any,
        inputs: Mapping[str, Any],
        reference: str | None,
        values: Mapping[str, Any] | None = None,
    ) -> Mapping[str, Any] | None:
        binding = inputs.get("binding") if isinstance(inputs.get("binding"), Mapping) else {}
        explicit = [
            inputs.get("target_subject_id"),
            inputs.get("image_subject_id"),
            inputs.get("subject_id"),
            binding.get("target_subject_id"),
            binding.get("image_subject_id"),
            binding.get("subject_id"),
        ]
        explicit = [value for value in explicit if value is not None]
        if any(not isinstance(value, str) or not value for value in explicit):
            raise UnknownTargetError("explicit image target subject is malformed")
        if len(set(explicit)) > 1:
            raise AmbiguousImageBindingError("multiple explicit image subjects were supplied")
        if explicit:
            try:
                return context.identity.subject(explicit[0])
            except (UnknownIdentityError, KeyError, ValueError) as exc:
                raise UnknownTargetError("explicit image target subject is unknown", details={"subject_id": explicit[0]}) from exc
        records = context.identity.records()
        matches = []
        for item in records.get("subjects", ()):
            if item.get("subject_kind") not in {"target", "image"}:
                continue
            candidate = _subject_value(item, "reference", "image_reference", "requested_reference")
            if reference and candidate == reference:
                matches.append(item)
        if len(matches) > 1:
            raise AmbiguousImageBindingError("image reference matches multiple subjects", details={"reference": reference})
        if matches:
            return matches[0]
        identities = values.get("identities", {}) if isinstance(values, Mapping) else {}
        if not identities:
            return None
        identity_matches = []
        for item in records.get("subjects", ()):
            if item.get("subject_kind") not in {"target", "image"}:
                continue
            subject_identities = _subject_image_values(item)
            if any(subject_identities.get(field) == value for field, value in identities.items()):
                identity_matches.append(item)
        if len(identity_matches) > 1:
            raise AmbiguousImageBindingError("image identity matches multiple subjects")
        return identity_matches[0] if identity_matches else None

    @staticmethod
    def _check_subject(subject: Mapping[str, Any], values: Mapping[str, Any]) -> None:
        if subject.get("subject_kind") not in {"target", "image"}:
            raise ImageBindingError("binding subject is not a target or image", details={"subject_kind": subject.get("subject_kind")})
        existing_reference = _subject_value(subject, "reference", "image_reference", "requested_reference")
        if values.get(REFERENCE_PREDICATE) and existing_reference and existing_reference != values[REFERENCE_PREDICATE]:
            raise ImageBindingError("image reference conflicts with bound subject", details={"reason": "CONFLICTING_REFERENCE"})
        existing = _subject_image_values(subject)
        for identity_field, observed in values.get("identities", {}).items():
            expected = existing.get(identity_field)
            if expected is None and identity_field == GENERIC_DIGEST:
                expected = existing.get(GENERIC_DIGEST)
            if expected is not None and _digest_text(expected) != observed:
                raise ConflictingImageDigestError(
                    "image digest conflicts with bound subject",
                    details={"reason": "CONFLICTING_DIGEST", "identity_kind": identity_field},
                )


def _subject_image_values(subject: Mapping[str, Any]) -> dict[str, Any]:
    values: dict[str, Any] = {}
    for source in (subject.get("attributes"), _subject_identity(subject), subject):
        if isinstance(source, Mapping):
            for field, value in image_identity_fields(source).items():
                if field in values and values[field] != value:
                    raise ConflictingImageDigestError(
                        "bound subject contains conflicting image identities",
                        details={"reason": "CONFLICTING_DIGEST", "identity_kind": field},
                    )
                values[field] = value
            if "image_digest" in source:
                if GENERIC_DIGEST in values and values[GENERIC_DIGEST] != source["image_digest"]:
                    raise ConflictingImageDigestError(
                        "bound subject contains conflicting image identities",
                        details={"reason": "CONFLICTING_DIGEST", "identity_kind": GENERIC_DIGEST},
                    )
                values[GENERIC_DIGEST] = source["image_digest"]
            if "expected_image_identity" in source:
                if GENERIC_DIGEST in values and values[GENERIC_DIGEST] != source["expected_image_identity"]:
                    raise ConflictingImageDigestError(
                        "bound subject contains conflicting image identities",
                        details={"reason": "CONFLICTING_DIGEST", "identity_kind": GENERIC_DIGEST},
                    )
                values[GENERIC_DIGEST] = source["expected_image_identity"]
    return values


__all__ = [
    "AmbiguousImageBindingError",
    "ConflictingImageDigestError",
    "DIGEST_PREDICATE",
    "IMAGE_PREDICATES",
    "ImageBindingAdapter",
    "ImageBindingError",
    "InputSequenceLimitError",
    "MalformedProvenanceError",
    "REFERENCE_PREDICATE",
    "TRIVY_ARTIFACT_ID",
    "LOCAL_IMAGE_ID",
    "REGISTRY_MANIFEST_DIGEST",
    "REGISTRY_INDEX_DIGEST",
    "UnknownTargetError",
]
