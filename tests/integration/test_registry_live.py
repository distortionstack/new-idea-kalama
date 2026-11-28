import os
import unittest

from kalama.remediation.discovery.contracts import VerificationLevel
from kalama.remediation.discovery.service import RemediationDiscoveryService
from kalama.target.victim_manager import SubprocessCommandRunner


LIVE = os.environ.get("KALAMA_LIVE_REGISTRY") == "1"


@unittest.skipUnless(LIVE, "set KALAMA_LIVE_REGISTRY=1 for public registry metadata smoke tests")
class LiveRegistryIntegrationTests(unittest.TestCase):
    CASES = (
        ("maven", "org.apache.commons/commons-lang3", "3.12.0", "999.999.999"),
        ("npm", "lodash", "4.17.21", "9999.9999.9999"),
        ("pypi", "requests", "2.31.0", "9999.0.0"),
        ("cargo", "serde", "1.0.197", "9999.0.0"),
    )

    def service(self):
        resolver = os.environ.get("KALAMA_REGISTRY_RESOLVER")
        self.assertTrue(resolver, "KALAMA_REGISTRY_RESOLVER is required")
        return RemediationDiscoveryService(
            runner=SubprocessCommandRunner(), registry_resolver_path=resolver)

    @staticmethod
    def occurrence(ecosystem, package, installed, fixed):
        return {
            "canonical_cve_id": "CVE-LIVE", "package_uid": f"{ecosystem}:{package}",
            "package_name": package.rsplit("/", 1)[-1],
            "package_purl": f"pkg:{ecosystem}/{package}@{installed}",
            "installed_version": installed, "fixed_versions": [fixed],
            "result_class": "lang-pkgs", "result_type": ecosystem,
        }

    def test_positive_exact_versions_are_metadata_verified(self):
        service = self.service()
        for ecosystem, package, version, _ in self.CASES:
            with self.subTest(ecosystem=ecosystem):
                occurrence = self.occurrence(ecosystem, package, "0.0.1", version)
                _, results = service.discover_bundle(["CVE-LIVE"], [occurrence])
                self.assertEqual("DISCOVERED", results[0].status.value)
                self.assertTrue(any(
                    VerificationLevel.METADATA_VERIFIED in verification.levels
                    for verification in results[0].verification_results))

    def test_nonexistent_exact_versions_do_not_create_verified_resources(self):
        service = self.service()
        for ecosystem, package, version, missing in self.CASES:
            with self.subTest(ecosystem=ecosystem):
                occurrence = self.occurrence(ecosystem, package, version, missing)
                _, results = service.discover_bundle(["CVE-LIVE"], [occurrence])
                self.assertEqual("NOT_FOUND", results[0].status.value)
                self.assertFalse(any(
                    VerificationLevel.METADATA_VERIFIED in verification.levels
                    for verification in results[0].verification_results))


if __name__ == "__main__":
    unittest.main()
