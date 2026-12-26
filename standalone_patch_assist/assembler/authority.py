"""Host-pinned verification of finding/instance assertions in Trivy JSON."""

import hashlib
import json
import re
import gzip
import lzma
import html
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.parse import parse_qs
from urllib.request import HTTPRedirectHandler, Request, build_opener
from standalone_evidence_collector.serialization import canonical_bytes
from standalone_evidence_collector.acquisition.package import _debian_version_compare


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class PackageAvailabilityAuthority:
    """Independently verify Debian package metadata before admitting unknown sources."""

    def __init__(self, *, allowed_hosts=(), allowed_urls=(), allowed_paths=(), timeout_seconds=3.0, max_bytes=8 * 1024 * 1024):
        self.allowed_hosts = {str(item).lower() for item in allowed_hosts}
        self.allowed_urls = {str(item) for item in allowed_urls}
        self.allowed_paths = {Path(item).expanduser().resolve() for item in allowed_paths}
        self.timeout_seconds = timeout_seconds
        self.max_bytes = max_bytes
        self._cache = {}
        self.failure_reason = "NOT_FOUND"

    def _bytes(self, locator):
        kind, value = locator.get("kind"), locator.get("value")
        if not isinstance(value, str) or kind not in {"uri", "file_path"}:
            self.failure_reason = "UNTRUSTED_SOURCE"
            return None
        if kind == "file_path":
            path = Path(value).expanduser().resolve()
            if not self.allowed_paths or not any(path == root or root in path.parents for root in self.allowed_paths):
                self.failure_reason = "UNTRUSTED_SOURCE"
                return None
            try:
                data = path.read_bytes()
            except OSError:
                self.failure_reason = "SOURCE_READ_ERROR"
                return None
        else:
            parsed = urlparse(value)
            if parsed.scheme not in {"http", "https"} or parsed.username or parsed.password:
                self.failure_reason = "UNTRUSTED_SOURCE"
                return None
            if not parsed.hostname or parsed.hostname.lower() not in self.allowed_hosts or (self.allowed_urls and value not in self.allowed_urls):
                self.failure_reason = "UNTRUSTED_SOURCE"
                return None
            try:
                request = Request(value, headers={"Accept": "application/octet-stream"}, method="GET")
                with build_opener(_NoRedirect()).open(request, timeout=self.timeout_seconds) as response:
                    chunks, total = [], 0
                    while True:
                        chunk = response.read(min(64 * 1024, self.max_bytes - total + 1))
                        if not chunk:
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                        if total > self.max_bytes:
                            self.failure_reason = "CONTENT_LIMIT"
                            return None
                    data = b"".join(chunks)
            except (OSError, HTTPError, URLError):
                self.failure_reason = "NETWORK_ERROR"
                return None
        return data

    def _content(self, source, bundle, *, reference=None):
        self.failure_reason = "NOT_FOUND"
        locator = source.get("locator", {})
        value = locator.get("value") if isinstance(locator, dict) else None
        if reference is not None:
            if (not isinstance(reference, dict)
                    or reference.get("source_identity_id") != source.get("source_identity_id")):
                return None
            if reference.get("locator") is not None and reference.get("locator") != locator:
                return None
            content_id = next(
                (item for item in bundle.get("contents", ())
                 if item.get("content_identity_id") == reference.get("content_identity_id")),
                None,
            )
            expected = content_id
        else:
            expected = next((item for item in bundle.get("contents", ())
                             if item.get("content_identity_id") == source.get("content_identity_id")), None)
            if expected is None:
                ref_ids = {r.get("evidence_reference_id") for r in bundle.get("evidence_references", ())
                           if r.get("source_identity_id") == source.get("source_identity_id")}
                ref = next((r for r in bundle.get("evidence_references", ()) if r.get("evidence_reference_id") in ref_ids), None)
                expected = next((c for c in bundle.get("contents", ()) if ref and c.get("content_identity_id") == ref.get("content_identity_id")), None)
            content_id = None
            for item in bundle.get("contents", ()):
                if item.get("content_identity_id") == source.get("content_identity_id"):
                    content_id = item
                    break
            if content_id is None:
                # Source records created by the runtime do not carry the content id;
                # callers must link through the evidence reference instead.
                ref_ids = {r.get("evidence_reference_id") for r in bundle.get("evidence_references", ())
                           if r.get("source_identity_id") == source.get("source_identity_id")}
                ref = next((r for r in bundle.get("evidence_references", ()) if r.get("evidence_reference_id") in ref_ids), None)
                content_id = next((c for c in bundle.get("contents", ()) if ref and c.get("content_identity_id") == ref.get("content_identity_id")), None)
        expected_key = (value, expected.get("digest", {}).get("value") if isinstance(expected, dict) else None,
                        expected.get("byte_length") if isinstance(expected, dict) else None)
        if expected_key in self._cache:
            return self._cache[expected_key]
        data = self._bytes(locator)
        if data is None:
            return None
        if not isinstance(content_id, dict):
            return None
        digest = content_id.get("digest", {}).get("value")
        if digest != hashlib.sha256(data).hexdigest() or content_id.get("byte_length") != len(data):
            self.failure_reason = "DIGEST_MISMATCH"
            return None
        result = (data, content_id)
        self._cache[expected_key] = result
        return result

    @staticmethod
    def _versions(data):
        if data[:2] == b"\x1f\x8b":
            data = gzip.decompress(data)
        elif data[:6] == b"\xfd7zXZ\x00":
            data = lzma.decompress(data)
        versions = {}
        for block in re.split(r"\n\s*\n", data.decode("utf-8", "replace")):
            fields = {}
            for line in block.splitlines():
                if ":" in line and not line.startswith((" ", "\t")):
                    key, value = line.split(":", 1)
                    fields[key] = value.strip()
            if fields.get("Package") and fields.get("Version"):
                versions.setdefault(fields["Package"], set()).add(fields["Version"])
        return versions

    def __call__(self, kind, record, bundle):
        self.failure_reason = "UNSUPPORTED"
        if kind not in {"source", "availability"}:
            return False
        if kind == "source":
            return self._content(record, bundle) is not None
        predicate = record.get("predicate")
        if predicate not in {"package.available_version", "repository.version_available", "repository.package_available"}:
            return False
        provenance = record.get("provenance", {})
        source = next((item for item in bundle.get("sources", ()) if item.get("source_identity_id") == provenance.get("source_identity_id")), None)
        if not isinstance(source, dict):
            return False
        content = self._content(source, bundle)
        if content is None:
            return False
        candidate = next((item for item in bundle.get("identities", {}).get("candidates", ()) if item.get("candidate_id") == record.get("subject_ref")), None)
        if not isinstance(candidate, dict):
            return False
        package_name = candidate.get("name")
        versions = self._versions(content[0]).get(package_name, set())
        value = record.get("value", {}).get("value")
        if predicate == "package.available_version":
            return isinstance(value, str) and value == candidate.get("version") and value in versions
        return isinstance(value, bool) and value is True and candidate.get("version") in versions


_DEBIAN_CODENAMES = {
    "7": "wheezy",
    "8": "jessie",
    "9": "stretch",
    "10": "buster",
    "11": "bullseye",
    "12": "bookworm",
    "13": "trixie",
    "14": "forky",
}


def _token_in_text(text, token):
    if not isinstance(text, str) or not isinstance(token, str) or not token:
        return False
    pattern = r"(?<![A-Za-z0-9.+:~_-])" + re.escape(token) + r"(?![A-Za-z0-9.+:~_-])"
    return re.search(pattern, text) is not None


def _package_in_text(text, name):
    if not isinstance(text, str) or not isinstance(name, str) or not name:
        return False
    for raw_token in re.findall(r"[A-Za-z0-9][A-Za-z0-9+._:-]*", text):
        token = raw_token.strip(".:,;()")
        if not token:
            continue
        if token == name:
            return True
        if len(token) > 1 and name.startswith(token + "-"):
            return True
    return False


def _html_rows(text):
    rows = []
    for row in re.findall(r"<tr\b[^>]*>(.*?)</tr>", text, flags=re.IGNORECASE | re.DOTALL):
        cells = []
        for cell in re.findall(r"<t[dh]\b[^>]*>(.*?)</t[dh]>", row, flags=re.IGNORECASE | re.DOTALL):
            cleaned = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", cell)).strip()
            if cleaned:
                cells.append(cleaned)
        if cells:
            rows.append(cells)
    return rows


def _release_candidates(bundle, candidate):
    values = set()

    def add(value):
        if not isinstance(value, str):
            return
        normalized = value.strip().casefold()
        if not normalized:
            return
        if normalized in _DEBIAN_CODENAMES.values():
            values.add(normalized)
            return
        if normalized.startswith("debian-"):
            add(normalized[len("debian-"):])
            return
        if re.fullmatch(r"\d+(?:\.\d+)*", normalized):
            major = normalized.split(".", 1)[0]
            if major in _DEBIAN_CODENAMES:
                values.add(_DEBIAN_CODENAMES[major])

    purl = candidate.get("purl") if isinstance(candidate, dict) else None
    if isinstance(purl, str) and "?" in purl:
        query = parse_qs(purl.split("?", 1)[1])
        for item in query.get("distro", ()):
            add(item)
    observations = bundle.get("observations", ()) if isinstance(bundle, dict) else ()
    for observation in observations if isinstance(observations, (list, tuple)) else ():
        if not isinstance(observation, dict):
            continue
        if observation.get("predicate") not in {"target.os.name", "target.os.version"}:
            continue
        value = observation.get("value")
        if isinstance(value, dict):
            add(value.get("value"))
    return values


def _advisory_matches(text, bundle, candidate, cve, source_package):
    """Read a source-package fixed threshold, not a later binary version token."""
    if not _token_in_text(text, cve) or not source_package:
        return False
    releases = _release_candidates(bundle, candidate)
    if len(releases) != 1:
        return False
    thresholds = set()
    for cells in _html_rows(text):
        if (len(cells) >= 4 and cells[0].split()[0] == source_package
                and cells[1] == "source" and cells[2].casefold() in releases
                and re.fullmatch(r"[0-9][A-Za-z0-9.+:~_-]*", cells[3])):
            thresholds.add(cells[3])
    return len(thresholds) == 1 and _debian_version_compare(candidate["version"], next(iter(thresholds))) >= 0


class DebianSecurityTrackerAuthority:
    """Verify a candidate correction against the Debian Security Tracker HTML."""

    def __init__(self, *, allowed_hosts=("security-tracker.debian.org",), allowed_urls=(), repository_hosts=("archive.debian.org", "snapshot.debian.org"), timeout_seconds=5.0, max_bytes=2 * 1024 * 1024):
        self.allowed_hosts = {str(item).lower() for item in allowed_hosts}
        self.allowed_urls = {str(item) for item in allowed_urls}
        self.repository_hosts = {str(item).lower() for item in repository_hosts}
        self.timeout_seconds = timeout_seconds
        self.max_bytes = max_bytes
        self._cache = {}
        self.failure_reason = "NOT_FOUND"

    @staticmethod
    def _content_record(bundle, content_id):
        return next(
            (item for item in bundle.get("contents", ())
             if isinstance(item, dict) and item.get("content_identity_id") == content_id),
            None,
        )

    @staticmethod
    def _content_matches(data, content):
        if not isinstance(content, dict):
            return False
        digest = content.get("digest")
        if not isinstance(digest, dict) or digest.get("algorithm") != "sha256":
            return False
        if digest.get("encoding") not in {None, "hex"}:
            return False
        if digest.get("value") != hashlib.sha256(data).hexdigest():
            return False
        return content.get("byte_length") == len(data)

    def _content(self, source, bundle, *, reference=None):
        self.failure_reason = "NOT_FOUND"
        if not isinstance(source, dict):
            return None
        locator = source.get("locator")
        if not isinstance(locator, dict) or locator.get("kind") != "uri":
            return None
        url = locator.get("value")
        if not isinstance(url, str) or url not in self.allowed_urls:
            self.failure_reason = "UNTRUSTED_SOURCE"
            return None
        hostname = urlparse(url).hostname
        if not hostname or hostname.lower() not in self.allowed_hosts:
            self.failure_reason = "UNTRUSTED_SOURCE"
            return None
        if reference is not None:
            if not isinstance(reference, dict) or reference.get("source_identity_id") != source.get("source_identity_id"):
                return None
            if reference.get("locator") != locator:
                return None
            content = self._content_record(bundle, reference.get("content_identity_id"))
            expected = [content] if isinstance(content, dict) else []
        else:
            references = [
                item for item in bundle.get("evidence_references", ())
                if isinstance(item, dict) and item.get("source_identity_id") == source.get("source_identity_id")
            ]
            expected = [self._content_record(bundle, item.get("content_identity_id")) for item in references]
            if not expected or any(not isinstance(item, dict) for item in expected):
                return None
        if not expected:
            return None
        key = (url, tuple((item.get("digest", {}).get("value"), item.get("byte_length")) for item in expected))
        if key in self._cache:
            return self._cache[key]
        try:
            request = Request(url, headers={"Accept": "text/html"}, method="GET")
            with build_opener(_NoRedirect()).open(request, timeout=self.timeout_seconds) as response:
                data = response.read(self.max_bytes + 1)
        except (OSError, HTTPError, URLError):
            self.failure_reason = "NETWORK_ERROR"
            return None
        if len(data) > self.max_bytes:
            self.failure_reason = "CONTENT_LIMIT"
            return None
        if not any(self._content_matches(data, item) for item in expected):
            self.failure_reason = "DIGEST_MISMATCH"
            return None
        result = html.unescape(data.decode("utf-8", "replace"))
        self._cache[key] = result
        return result

    def __call__(self, kind, record, bundle):
        self.failure_reason = "UNSUPPORTED"
        if kind == "source":
            return self._content(record, bundle) is not None
        if kind != "relation" or not isinstance(record, dict) or record.get("predicate") != "candidate.corrects":
            return False
        verification = record.get("verification")
        if (not isinstance(verification, dict) or verification.get("status") != "VERIFIED"
                or verification.get("method") != "debian-security-tracker-v1"):
            return False
        subject, obj = record.get("subject"), record.get("object")
        if (not isinstance(subject, dict) or not isinstance(obj, dict)
                or subject.get("identity_kind") != "candidate" or obj.get("identity_kind") != "finding"):
            return False
        candidate_id, finding_id = subject.get("identity_id"), obj.get("identity_id")
        if not all(isinstance(item, str) and item for item in (candidate_id, finding_id)):
            return False
        if not isinstance(record.get("origin_attempt_id"), str) or not record.get("origin_attempt_id"):
            return False
        evidence_ids = record.get("evidence_reference_ids")
        if (not isinstance(evidence_ids, list) or not evidence_ids
                or any(not isinstance(item, str) or not item for item in evidence_ids)):
            return False
        refs = {
            item.get("evidence_reference_id"): item
            for item in bundle.get("evidence_references", ())
            if isinstance(item, dict)
        }
        references = [refs.get(ref_id) for ref_id in evidence_ids]
        if any(not isinstance(item, dict) for item in references):
            return False
        provenance = record.get("provenance")
        if not isinstance(provenance, dict):
            return False
        source_id, acquisition_id = provenance.get("source_identity_id"), provenance.get("acquisition_event_id")
        if not all(isinstance(item, str) and item for item in (source_id, acquisition_id)):
            return False
        if any(item.get("source_identity_id") != source_id or item.get("acquisition_event_id") != acquisition_id
               for item in references):
            return False
        acquisition = next(
            (item for item in bundle.get("acquisitions", ())
             if isinstance(item, dict) and item.get("acquisition_event_id") == acquisition_id),
            None,
        )
        if (not isinstance(acquisition, dict) or acquisition.get("source_identity_id") != source_id
                or acquisition.get("status") != "succeeded"):
            return False
        source = next(
            (item for item in bundle.get("sources", ())
             if isinstance(item, dict) and item.get("source_identity_id") == source_id),
            None,
        )
        if not isinstance(source, dict):
            return False
        texts = [self._content(source, bundle, reference=item) for item in references]
        if any(text is None for text in texts):
            return False
        self.failure_reason = "NOT_FOUND"
        identities = bundle.get("identities", {}) if isinstance(bundle.get("identities"), dict) else {}
        findings = [
            item for item in identities.get("subjects", ())
            if isinstance(item, dict) and item.get("subject_id") == finding_id
        ]
        candidates = [
            item for item in identities.get("candidates", ())
            if isinstance(item, dict) and item.get("candidate_id") == candidate_id
        ]
        if len(findings) != 1 or findings[0].get("subject_kind") != "finding" or len(candidates) != 1:
            return False
        finding, candidate = findings[0], candidates[0]
        try:
            canonical = json.loads(finding.get("identity_key", {}).get("canonical_form", "{}"))
        except (TypeError, ValueError):
            return False
        if not isinstance(canonical, dict):
            return False
        availability = [item for item in bundle.get("observations", ())
                        if item.get("predicate") == "package.available_version"
                        and item.get("subject_ref") == candidate_id
                        and item.get("value", {}).get("value") == candidate.get("version")]
        if len(availability) != 1:
            return False
        observation = availability[0]
        repo_ref_ids = observation.get("evidence_references", ())
        repo_refs = [refs.get(item) for item in repo_ref_ids]
        if len(repo_refs) != 1 or not isinstance(repo_refs[0], dict):
            return False
        repo_ref = repo_refs[0]
        repo_source = next((item for item in bundle.get("sources", ())
                            if item.get("source_identity_id") == repo_ref.get("source_identity_id")), None)
        if not isinstance(repo_source, dict) or repo_source.get("authority") != "package-acquisition":
            return False
        repo_url = repo_source.get("locator", {}).get("value")
        repo_host = urlparse(repo_url).hostname if isinstance(repo_url, str) else None
        repo_provenance = observation.get("provenance", {})
        if (urlparse(repo_url).scheme != "https" or repo_host not in self.repository_hosts
                or repo_ref.get("source_identity_id") != repo_provenance.get("source_identity_id")
                or repo_ref.get("acquisition_event_id") != repo_provenance.get("acquisition_event_id")
                or repo_ref.get("content_identity_id") != repo_provenance.get("content_identity_id")
                or repo_ref.get("snapshot_identity_id") != repo_provenance.get("snapshot_identity_id")):
            return False
        repo_authority = PackageAvailabilityAuthority(allowed_hosts=(repo_host,), allowed_urls=(repo_url,))
        if not repo_authority("availability", observation, bundle):
            self.failure_reason = repo_authority.failure_reason
            return False
        repo_content = repo_authority._content(repo_source, bundle, reference=repo_ref)
        if repo_content is None:
            self.failure_reason = repo_authority.failure_reason
            return False
        fields = DebianPackageCompatibilityAuthority._record(repo_content[0], candidate.get("name"), candidate.get("version"))
        source_package = fields.get("Source", candidate.get("name")).split(" (", 1)[0] if fields else None
        repo_path = urlparse(repo_url).path
        releases = _release_candidates(bundle, candidate)
        if (not fields or fields.get("Architecture") != parse_qs(urlparse(candidate.get("purl", "")).query).get("arch", [None])[0]
                or len(releases) != 1 or not any(f"/{release}/" in repo_path for release in releases)):
            return False
        return _advisory_matches(texts[0], bundle, candidate, canonical.get("vulnerability_id"), source_package)


class DebianPackageCompatibilityAuthority:
    """Verify package-level compatibility without claiming runtime compatibility."""

    def __init__(self, *, allowed_hosts=(), allowed_urls=()):
        self._content_authority = PackageAvailabilityAuthority(allowed_hosts=allowed_hosts, allowed_urls=allowed_urls)
        self.failure_reason = "NOT_FOUND"

    @staticmethod
    def _record(data, package_name, version):
        if data[:2] == b"\x1f\x8b":
            data = gzip.decompress(data)
        if data[:6] == b"\xfd7zXZ\x00":
            data = lzma.decompress(data)
        for block in re.split(r"\n\s*\n", data.decode("utf-8", "replace")):
            fields = {}
            for line in block.splitlines():
                if ":" in line and not line.startswith((" ", "\t")):
                    key, value = line.split(":", 1)
                    fields[key] = value.strip()
            if fields.get("Package") == package_name and fields.get("Version") == version:
                return fields
        return None

    def __call__(self, kind, record, bundle):
        self.failure_reason = "UNSUPPORTED"
        if kind == "source":
            accepted = self._content_authority("source", record, bundle)
            self.failure_reason = self._content_authority.failure_reason
            return accepted
        if kind != "relation" or not isinstance(record, dict) or record.get("predicate") != "candidate.compatible":
            return False
        verification = record.get("verification")
        if (not isinstance(verification, dict) or verification.get("status") != "VERIFIED"
                or verification.get("method") != "debian-package-metadata-v1"):
            return False
        subject, obj = record.get("subject"), record.get("object")
        if (not isinstance(subject, dict) or not isinstance(obj, dict)
                or subject.get("identity_kind") != "candidate"
                or obj.get("identity_kind") not in {"component", "component_instance"}):
            return False
        candidate_id, component_id = subject.get("identity_id"), obj.get("identity_id")
        if not all(isinstance(item, str) and item for item in (candidate_id, component_id)):
            return False
        if not isinstance(record.get("origin_attempt_id"), str) or not record.get("origin_attempt_id"):
            return False
        evidence_ids = record.get("evidence_reference_ids")
        if (not isinstance(evidence_ids, list) or not evidence_ids
                or any(not isinstance(item, str) or not item for item in evidence_ids)):
            return False
        refs = {item.get("evidence_reference_id"): item for item in bundle.get("evidence_references", ())
                if isinstance(item, dict)}
        ref = refs.get(evidence_ids[0])
        if not isinstance(ref, dict):
            return False
        provenance = record.get("provenance")
        if not isinstance(provenance, dict):
            return False
        source_id, acquisition_id = provenance.get("source_identity_id"), provenance.get("acquisition_event_id")
        if not all(isinstance(item, str) and item for item in (source_id, acquisition_id)):
            return False
        if ref.get("source_identity_id") != source_id or ref.get("acquisition_event_id") != acquisition_id:
            return False
        acquisition = next((item for item in bundle.get("acquisitions", ())
                            if isinstance(item, dict) and item.get("acquisition_event_id") == acquisition_id), None)
        if (not isinstance(acquisition, dict) or acquisition.get("source_identity_id") != source_id
                or acquisition.get("status") != "succeeded"):
            return False
        source = next((item for item in bundle.get("sources", ()) if item.get("source_identity_id") == source_id), None)
        if not isinstance(source, dict):
            return False
        content = self._content_authority._content(source, bundle, reference=ref)
        if content is None:
            self.failure_reason = self._content_authority.failure_reason
            return False
        self.failure_reason = "NOT_FOUND"
        candidate = next((item for item in bundle.get("identities", {}).get("candidates", ())
                          if item.get("candidate_id") == candidate_id), None)
        component = next((item for item in bundle.get("identities", {}).get("subjects", ())
                          if item.get("subject_id") == component_id and item.get("subject_kind") == obj.get("identity_kind")), None)
        if not isinstance(candidate, dict) or not isinstance(component, dict):
            return False
        material = json.loads(component.get("identity_key", {}).get("canonical_form", "{}"))
        component_material = material.get("component", material)
        fields = self._record(content[0], candidate.get("name"), candidate.get("version"))
        if not fields or not fields.get("Architecture") or not fields.get("Depends"):
            return False
        target_arch = next((item.get("value", {}).get("value") for item in bundle.get("observations", ())
                            if item.get("predicate") == "target.architecture"), None)
        target_os = next((item.get("value", {}).get("value") for item in bundle.get("observations", ())
                          if item.get("predicate") == "target.os.version"), None)
        query = parse_qs(urlparse(candidate.get("purl", "")).query)
        distro = query.get("distro", [None])[0]
        architecture = query.get("arch", [None])[0]
        return (component_material.get("name") == candidate.get("name")
                and fields.get("Architecture") in {target_arch, "all"}
                and architecture == target_arch and distro is not None
                and (target_os is None or distro.endswith(str(target_os)))
                and component_material.get("version") != candidate.get("version"))


class TrivyFindingAuthority:
    """Verify against a host-supplied report and digest, never a bundle-supplied pin."""

    def __init__(self, path, sha256):
        if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise ValueError("sha256 must be a lowercase SHA-256 digest")
        self.path = Path(path)
        self.sha256 = sha256
        self.canonical_sha256 = None

    def __call__(self, kind, record, bundle):
        if kind == "source":
            locator = record.get("locator", {}) if isinstance(record, dict) else {}
            if locator.get("kind") != "file_path" or Path(locator.get("value", "")).resolve() != self.path.resolve():
                return False
            try:
                data = self.path.read_bytes()
                return hashlib.sha256(data).hexdigest() == self.sha256 or hashlib.sha256(canonical_bytes(json.loads(data))).hexdigest() == self.sha256
            except (OSError, ValueError, TypeError):
                return False
        if (kind != "relation" or record.get("predicate") != "finding.affects"
                or record.get("verification", {}).get("method") != "trivy-json-pointer-v1"
                or record.get("subject", {}).get("identity_kind") != "finding"
                or record.get("object", {}).get("identity_kind") not in {"component", "component_instance"}):
            return False
        try:
            data = self.path.read_bytes()
            raw_digest = hashlib.sha256(data).hexdigest()
            try:
                canonical_digest = hashlib.sha256(canonical_bytes(json.loads(data))).hexdigest()
            except (TypeError, ValueError, json.JSONDecodeError):
                canonical_digest = None
            self.canonical_sha256 = canonical_digest
            if raw_digest != self.sha256 and canonical_digest != self.sha256:
                return False
            report = json.loads(data)
            target = bundle["request"]["target_reference"]["requested_reference"]
            expected_image = bundle["request"]["target_reference"].get("expected_image_identity")
            if (report.get("ArtifactType") != "container_image" or report.get("ArtifactName") != target
                    or not expected_image or report.get("ArtifactID") != expected_image):
                return False
            subjects = {s["subject_id"]: s for s in bundle["identities"]["subjects"]}
            finding = json.loads(subjects[record["subject"]["identity_id"]]["identity_key"]["canonical_form"])
            instance = json.loads(subjects[record["object"]["identity_id"]]["identity_key"]["canonical_form"])
            refs = {r["evidence_reference_id"]: r for r in bundle["evidence_references"]}
            contents = {c["content_identity_id"]: c for c in bundle["contents"]}
            sources = {s["source_identity_id"]: s for s in bundle.get("sources", ())}
            acquisitions = {a["acquisition_event_id"]: a for a in bundle.get("acquisitions", ())}
            for ref_id in record["evidence_reference_ids"]:
                ref = refs[ref_id]
                source = sources[ref["source_identity_id"]]
                acquisition = acquisitions[ref["acquisition_event_id"]]
                if (source.get("trust") not in {"trusted", "authoritative"}
                        or source.get("locator", {}).get("kind") != "file_path"
                        or Path(source["locator"].get("value", "")).resolve() != self.path.resolve()
                        or acquisition.get("source_identity_id") != ref["source_identity_id"]
                        or acquisition.get("status") != "succeeded"):
                    return False
                if contents[ref["content_identity_id"]]["digest"]["value"] not in {self.sha256, self.canonical_sha256}:
                    return False
                locator = ref["locator"]
                match = re.fullmatch(r"/Results/(0|[1-9][0-9]*)/Vulnerabilities/(0|[1-9][0-9]*)", locator["value"])
                if locator["kind"] != "json_pointer" or not match:
                    return False
                result = report["Results"][int(match[1])]
                item = result["Vulnerabilities"][int(match[2])]
                pkg = item["PkgIdentifier"]
                component = instance.get("component", instance)
                packages = [p for p in result.get("Packages", ())
                            if p.get("Identifier", {}).get("UID") == pkg.get("UID")
                            or (item.get("PkgPath") and p.get("FilePath") == item.get("PkgPath"))]
                findings = [v for v in result.get("Vulnerabilities", ()) if v.get("VulnerabilityID") == item["VulnerabilityID"]
                            and (v.get("PkgIdentifier", {}).get("UID") == pkg.get("UID")
                                 or (item.get("PkgPath") and v.get("PkgPath") == item.get("PkgPath")))]
                if len(findings) != 1 or (result.get("Packages") and len(packages) != 1):
                    return False
                if not (finding["vulnerability_id"] == item["VulnerabilityID"]
                        and finding["pkg_uid"] == pkg.get("UID")
                        and (record["object"]["identity_kind"] != "component_instance" or instance.get("location") == item.get("PkgPath"))
                        and (component.get("name") is None or component.get("name") == item.get("PkgName"))
                        and component.get("purl") == pkg.get("PURL")
                        and component.get("version") == item.get("InstalledVersion")
                        and (not result.get("Packages") or (packages[0].get("Name") == item["PkgName"]
                            and ((packages[0].get("Version") == item["InstalledVersion"])
                                 or (packages[0].get("Release") and f"{packages[0].get('Version')}-{packages[0].get('Release')}" == item["InstalledVersion"]))
                            and packages[0].get("Identifier") == pkg))):
                    return False
            return bool(record["evidence_reference_ids"])
        except (OSError, ValueError, TypeError, KeyError, IndexError):
            return False
