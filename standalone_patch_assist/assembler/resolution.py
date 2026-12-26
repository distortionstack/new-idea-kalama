"""Read evidence records without promoting legacy relations to verified facts."""

from collections.abc import Mapping
from copy import deepcopy
import json
import hashlib
from datetime import datetime
from standalone_evidence_collector.validation.core import _attempt_is_publishable

_ENDPOINTS = {
    "finding.affects": ({"finding"}, {"component", "component_instance", "image"}),
    "candidate.corrects": ({"candidate"}, {"finding"}),
    "candidate.applies_to_image": ({"candidate"}, {"image"}),
    "candidate.compatible": ({"candidate"}, {"component", "component_instance", "resource", "image"}),
    "artifact.previously_used": ({"candidate", "resource"}, {"component_instance"}),
    "image.derived_from": ({"image"}, {"image"}),
    "image.supersedes": ({"image"}, {"image"}),
}

def _attempts(bundle, request, provider=None):
    definitions = {d.get("task_definition_id"): d for d in request.get("task_definitions", ())}
    tasks = {t.get("task_id"): t for t in bundle.get("tasks", ()) if t.get("request_id") == request.get("request_id")
             and t.get("target") == request.get("target") and (provider is None or definitions.get(t.get("task_definition_id"), {}).get("provider_id") == provider)}
    return {a.get("attempt_id") for a in bundle.get("attempts", ()) if _attempt_is_publishable(a)
            and a.get("task_id") in tasks and a.get("attempt_id") in tasks[a["task_id"]].get("attempt_ids", ())}


def component_identity_groups(bundle, subject_ids):
    """Group component instances by their declared component identity.

    This is identity normalization only: it never creates an instance relation or
    merges instances with different component material.
    """
    subjects = {s.get("subject_id"): s for s in bundle.get("identities", {}).get("subjects", ())}
    groups = {}
    for subject_id in subject_ids:
        subject = subjects.get(subject_id, {})
        kind = subject.get("subject_kind")
        try:
            canonical = json.loads(subject.get("identity_key", {}).get("canonical_form", "{}"))
        except (TypeError, ValueError):
            canonical = {}
        material = canonical.get("component") if kind == "component_instance" else canonical
        if kind == "component" and isinstance(material, Mapping):
            material = {key: value for key, value in material.items() if key != "kind"}
        if kind not in {"component", "component_instance"} or not isinstance(material, Mapping):
            material = {"subject_id": subject_id}
        key = json.dumps(material, sort_keys=True, separators=(",", ":"))
        groups.setdefault(key, set()).add(subject_id)
    return {key: frozenset(values) for key, values in groups.items()}


def collapse_component_evidence(linked, groups):
    """Expose all evidence for one component identity under a stable representative."""
    for members in groups.values():
        representative = sorted(members, key=str)[0]
        for (predicate, subject), entries in tuple(linked.items()):
            if subject in members and subject != representative:
                linked[(predicate, representative)].extend(entries)
    return {key: sorted(members, key=str)[0] for key, members in groups.items()}


class EvidenceView:
    def __init__(self, bundle, authority=None):
        self._bundle = bundle
        self._authority = authority
        self.facts = tuple(deepcopy(bundle.get("fact_registry", {}).get("facts", ())))
        self.observations = tuple(deepcopy(bundle.get("observations", ())))
        self._relations = ()
        self._relation_outcomes = []
        self._source_failures = {}
        self._availability_failures = {}
        if bundle.get("contract_version") != "2.0.0":
            return
        request = bundle.get("request", {})
        if request.get("contract_version") != "2.0.0":
            return
        attempts = _attempts(bundle, request)
        refs = {item.get("evidence_reference_id"): item for item in bundle.get("evidence_references", ())}
        sources = set()
        for item in bundle.get("sources", ()):
            if self._authority is not None and self._authority("source", deepcopy(item), deepcopy(bundle)) is True:
                sources.add(item.get("source_identity_id"))
            else:
                self._source_failures[item.get("source_identity_id")] = getattr(self._authority, "last_reason", "UNTRUSTED_SOURCE")
        acquisitions = {item.get("acquisition_event_id"): item for item in bundle.get("acquisitions", ())}
        identities = bundle.get("identities", {})
        endpoints = {(item.get("subject_kind"), item.get("subject_id")) for item in identities.get("subjects", ())}
        endpoints.update(("candidate", item.get("candidate_id")) for item in identities.get("candidates", ()))
        endpoints.update(("resource", item.get("resource_id")) for item in identities.get("resources", ()))
        records = bundle.get("fact_registry", {}).get("relations", ())
        conflicts = {(r.get("predicate"), r.get("subject", {}).get("identity_id"), r.get("object", {}).get("identity_id"))
                     for r in records if isinstance(r, Mapping) and (r.get("status") == "CONFLICTING"
                     or r.get("verification", {}).get("status") in {"CONFLICTING", "REJECTED"})}
        accepted = []
        for record in records:
            if not isinstance(record, Mapping):
                continue
            subject, obj = record.get("subject", {}), record.get("object", {})
            verification, provenance = record.get("verification", {}), record.get("provenance", {})
            evidence = record.get("evidence_reference_ids", ())
            source, acquisition = provenance.get("source_identity_id"), provenance.get("acquisition_event_id")
            event = acquisitions.get(acquisition, {})
            allowed = _ENDPOINTS.get(record.get("predicate"), (set(), set()))
            key = record.get("relation_key", {})
            canonical = key.get("canonical_form", "")
            try:
                key_valid = (json.loads(canonical) == {"predicate": record.get("predicate"), "subject": subject, "object": obj}
                             and key.get("key_type") == "relation" and key.get("digest", {}).get("algorithm") == "sha256"
                             and key.get("digest", {}).get("value") == hashlib.sha256(canonical.encode()).hexdigest())
            except (ValueError, TypeError, AttributeError):
                key_valid = False
            temporal = record.get("temporal_context", {})
            temporal_valid = True
            if record.get("predicate") in {"artifact.previously_used", "image.derived_from", "image.supersedes"}:
                try:
                    date = datetime.fromisoformat(temporal.get("observed_at", "").replace("Z", "+00:00"))
                    temporal_valid = date.tzinfo is not None and (record.get("predicate") != "image.supersedes" or bool(temporal.get("tag")))
                except (ValueError, TypeError, AttributeError):
                    temporal_valid = False
            if (verification.get("status") != "VERIFIED" or record.get("status", "OBSERVED") not in {"OBSERVED", "DERIVED"}
                    or not isinstance(verification.get("method"), str) or not verification["method"].strip()
                    or not key_valid or not temporal_valid
                    or record.get("origin_attempt_id") not in attempts or not evidence
                    or subject.get("identity_kind") not in allowed[0] or obj.get("identity_kind") not in allowed[1]
                    or source not in sources or event.get("status") != "succeeded" or event.get("source_identity_id") != source
                    or event.get("request_id") != request.get("request_id")
                    or any(ref not in refs or refs[ref].get("source_identity_id") != source
                           or refs[ref].get("acquisition_event_id") != acquisition
                           or not any(o.get("origin_attempt_id") == record.get("origin_attempt_id") and ref in o.get("evidence_references", ()) for o in self.observations) for ref in evidence)
                    or (subject.get("identity_kind"), subject.get("identity_id")) not in endpoints
                    or (obj.get("identity_kind"), obj.get("identity_id")) not in endpoints
                    or (record.get("predicate"), subject.get("identity_id"), obj.get("identity_id")) in conflicts):
                status = ("REJECTED" if verification.get("status") == "REJECTED"
                          else "CONFLICTED" if record.get("status") == "CONFLICTING" or verification.get("status") == "CONFLICTING"
                          or (record.get("predicate"), subject.get("identity_id"), obj.get("identity_id")) in conflicts
                          else "UNVERIFIED" if source not in sources else "REJECTED")
                reason = ("explicit_relation_conflict" if status == "CONFLICTED" else
                          "explicit_relation_rejection" if verification.get("status") == "REJECTED" else
                          self._source_failures.get(source, "UNTRUSTED_SOURCE") if status == "UNVERIFIED" else
                          "invalid_relation_binding_or_provenance")
                self._relation_outcomes.append((record, status, reason))
                continue
            if authority is None or authority("relation", deepcopy(record), deepcopy(bundle)) is not True:
                self._relation_outcomes.append((record, "UNVERIFIED", getattr(authority, "last_reason", "host_authority_unverified")))
                continue
            accepted.append(deepcopy(record))
            self._relation_outcomes.append((record, "VERIFIED", "host_authority_verified"))
        self._relations = tuple(accepted)

    def relations(self, predicate, subject=None, object=None):
        return tuple(deepcopy(record) for record in self._relations
                     if record.get("predicate") == predicate
                     and (subject is None or record["subject"].get("identity_id") == subject)
                     and (object is None or record["object"].get("identity_id") == object))

    def relation_diagnostic(self, predicate, subject=None, object=None):
        """Explain resolution without changing the evidence or a Profile decision."""
        outcomes = [(record, status, reason) for record, status, reason in self._relation_outcomes
                    if record.get("predicate") == predicate
                    and (subject is None or record.get("subject", {}).get("identity_id") == subject)
                    and (object is None or record.get("object", {}).get("identity_id") == object)]
        for status in ("CONFLICTED", "VERIFIED", "REJECTED", "UNVERIFIED"):
            for record, actual, reason in outcomes:
                if actual == status:
                    return {"status": status, "reason": reason, "evidence_references": tuple(record.get("evidence_reference_ids", ())) }
        return {"status": "NOT_FOUND", "reason": "no_matching_relation", "evidence_references": ()}

    def candidate_availability(self, candidate_id):
        bundle = self._bundle
        if bundle.get("contract_version") != "2.0.0" or bundle.get("request", {}).get("contract_version") != "2.0.0":
            return ()
        identities, request = bundle.get("identities", {}), bundle.get("request", {})
        candidate = next((c for c in identities.get("candidates", ()) if c.get("candidate_id") == candidate_id), {})
        version = candidate.get("version")
        if not version:
            return ()
        resources = {r.get("resource_id") for r in identities.get("resources", ()) if r.get("candidate_id") == candidate_id}
        attempts = _attempts(bundle, request, "candidate-availability")
        refs = {r.get("evidence_reference_id"): r for r in bundle.get("evidence_references", ())}
        sources = set()
        for item in bundle.get("sources", ()):
            if self._authority is not None and self._authority("source", deepcopy(item), deepcopy(bundle)) is True:
                sources.add(item.get("source_identity_id"))
        acquisitions = {a.get("acquisition_event_id"): a for a in bundle.get("acquisitions", ())}
        grouped = {}
        for record in self.observations:
            if record.get("subject_ref") != candidate_id or record.get("origin_attempt_id") not in attempts or record.get("status") != "OBSERVED":
                continue
            verification = record.get("verification", {})
            if isinstance(verification, Mapping) and any(value in {"FAILED", "INCONCLUSIVE", "NOT_CHECKED", "NOT_APPLICABLE"} for value in verification.values() if isinstance(value, str)):
                continue
            try:
                key = json.loads(record["observation_key"]["canonical_form"])
            except (KeyError, TypeError, ValueError):
                continue
            if key.get("candidate") != candidate_id or key.get("resource") not in resources or key.get("predicate") != record.get("predicate"):
                continue
            provenance = record.get("provenance", {})
            source, acquisition = provenance.get("source_identity_id"), provenance.get("acquisition_event_id")
            event = acquisitions.get(acquisition, {})
            evidence = record.get("evidence_references", ())
            if (not evidence or source not in sources or event.get("status") != "succeeded" or event.get("source_identity_id") != source
                    or event.get("request_id") != request.get("request_id")
                    or any(ref not in refs or refs[ref].get("source_identity_id") != source
                           or refs[ref].get("acquisition_event_id") != acquisition for ref in evidence)):
                continue
            if self._authority is None or self._authority("availability", deepcopy(record), deepcopy(bundle)) is not True:
                self._availability_failures[candidate_id] = getattr(self._authority, "last_reason", "host_authority_unverified")
                continue
            typed_value = record.get("value", {})
            if not isinstance(typed_value, Mapping):
                continue
            value = typed_value.get("value")
            expected_type = "version" if record.get("predicate") == "package.available_version" else "boolean"
            if typed_value.get("value_type") != expected_type or (expected_type == "boolean" and not isinstance(value, bool)):
                continue
            group = grouped.setdefault((key["resource"], record["origin_attempt_id"], source, acquisition), {})
            group.setdefault(record.get("predicate"), []).append((value, evidence))
        needed = {"package.available_version": version, "repository.version_available": True, "repository.package_available": True}
        result = set()
        for group in grouped.values():
            if all(group.get(predicate) and all(v == expected for v, _ in group[predicate])
                   for predicate, expected in needed.items()):
                result.update(ref for predicate in needed for _, evidence in group[predicate] for ref in evidence)
        return tuple(sorted(result))

    def candidate_availability_diagnostic(self, candidate_id):
        refs = self.candidate_availability(candidate_id)
        if refs:
            return {"status": "VERIFIED", "reason": "host_authority_verified", "evidence_references": refs}
        records = [item for item in self.observations if item.get("subject_ref") == candidate_id
                   and item.get("predicate") in {"package.available_version", "repository.version_available", "repository.package_available"}]
        if not records:
            return {"status": "NOT_FOUND", "reason": "no_candidate_availability_records", "evidence_references": ()}
        if any(item.get("status") == "CONFLICTING" for item in records):
            status, reason = "CONFLICTED", "conflicting_availability_record"
        elif any(item.get("predicate") in {"repository.version_available", "repository.package_available"}
                 and item.get("value", {}).get("value") is False for item in records):
            status, reason = "NOT_FOUND", "repository_reports_candidate_absent"
        else:
            status, reason = "UNVERIFIED", self._availability_failures.get(candidate_id, "availability_binding_or_host_verification_incomplete")
        return {"status": status, "reason": reason,
                "evidence_references": tuple(sorted({ref for item in records for ref in item.get("evidence_references", ())}))}


def resolve_evidence(bundle, *, authority=None):
    """Resolve only assertions independently accepted by trusted host code."""
    if not isinstance(bundle, Mapping):
        raise TypeError("bundle must be a mapping")
    if authority is not None and not callable(authority):
        raise TypeError("authority must be callable")
    return EvidenceView(bundle, authority)
