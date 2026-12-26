"""Extract candidate finding/instance bindings from an already saved Trivy report."""

import hashlib
import json
from pathlib import Path


def extract_finding_instances(path, *, expected_sha256, target, vulnerability_id):
    """Return source-backed proposals; the caller must independently verify them."""
    raw = Path(path).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected_sha256:
        raise ValueError("Trivy report does not match the independently supplied digest")
    document = json.loads(raw)
    if document.get("ArtifactName") != target or not isinstance(document.get("Results"), list):
        raise ValueError("Trivy report target or results do not match")
    bindings = []
    for result_index, result in enumerate(document["Results"]):
        packages = result.get("Packages") or []
        for index, finding in enumerate(result.get("Vulnerabilities") or []):
            if finding.get("VulnerabilityID") != vulnerability_id:
                continue
            identifier = finding.get("PkgIdentifier") or {}
            uid, purl, location = identifier.get("UID"), identifier.get("PURL"), finding.get("PkgPath")
            if not all(isinstance(x, str) and x for x in (uid, purl, location, finding.get("InstalledVersion"), finding.get("PkgName"))):
                continue
            matches = [p for p in packages if (p.get("Identifier") or {}).get("UID") == uid]
            if len(matches) != 1:
                continue
            package = matches[0]
            if (package.get("FilePath") != location or package.get("Name") != finding["PkgName"]
                    or package.get("Version") != finding["InstalledVersion"]
                    or (package.get("Identifier") or {}).get("PURL") != purl):
                continue
            bindings.append({
                "finding": {"kind": "finding", "vulnerability_id": vulnerability_id, "pkg_uid": uid},
                "instance": {"kind": "component_instance", "component": {"purl": purl, "version": finding["InstalledVersion"]}, "location": location},
                "locator": {"kind": "json_pointer", "value": f"/Results/{result_index}/Vulnerabilities/{index}"},
                "source_sha256": digest,
            })
    return bindings
