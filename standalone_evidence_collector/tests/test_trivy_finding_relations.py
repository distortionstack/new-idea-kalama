import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from standalone_evidence_collector.providers.adapters.trivy_import.finding_relations import extract_finding_instances


class TrivyFindingRelationsTests(unittest.TestCase):
    def test_bindings_require_same_report_package_uid_and_path(self):
        report = {"ArtifactName": "image:tag", "Results": [{"Packages": [{"Name": "lib", "Version": "1", "FilePath": "/a", "Identifier": {"UID": "u", "PURL": "pkg:maven/x/lib@1"}}],
                  "Vulnerabilities": [{"VulnerabilityID": "CVE-TEST", "PkgName": "lib", "InstalledVersion": "1", "PkgPath": "/a", "PkgIdentifier": {"UID": "u", "PURL": "pkg:maven/x/lib@1"}}]}]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            def extract():
                raw = json.dumps(report).encode()
                path.write_bytes(raw)
                return extract_finding_instances(path, expected_sha256=hashlib.sha256(raw).hexdigest(), target="image:tag", vulnerability_id="CVE-TEST")
            self.assertEqual("/Results/0/Vulnerabilities/0", extract()[0]["locator"]["value"])
            report["Results"][0]["Packages"][0]["FilePath"] = "/other"
            self.assertEqual([], extract())
            with self.assertRaises(ValueError):
                extract_finding_instances(path, expected_sha256="0" * 64, target="image:tag", vulnerability_id="CVE-TEST")


if __name__ == "__main__":
    unittest.main()
