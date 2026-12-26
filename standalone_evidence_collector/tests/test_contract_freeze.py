import hashlib
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ContractFreezeTests(unittest.TestCase):
    def test_frozen_schema_hashes_match(self):
        manifest = json.loads((ROOT / "contract-freeze.json").read_text())
        self.assertEqual(manifest["status"], "FROZEN")
        schema_root = ROOT / manifest["schema_root"]
        for filename, expected in manifest["schemas"].items():
            actual = hashlib.sha256((schema_root / filename).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, filename)


if __name__ == "__main__":
    unittest.main()
