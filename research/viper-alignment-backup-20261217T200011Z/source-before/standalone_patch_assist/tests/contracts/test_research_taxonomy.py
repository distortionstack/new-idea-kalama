import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from standalone_patch_assist.research_taxonomy import (
    MAX_BYTES, TaxonomyError, ancestors, canonical_bytes, children,
    content_hash, load_taxonomy, register_taxonomy, validate_taxonomy,
)


FIXTURE = Path(__file__).parent / "fixtures/synthetic-taxonomy.json"


class TaxonomyTests(unittest.TestCase):
    def setUp(self):
        self.taxonomy = load_taxonomy(FIXTURE)

    def category(self, ident, parent=None):
        result = copy.deepcopy(self.taxonomy["categories"][0])
        result.update(id=ident, parent_id=parent)
        return result

    def test_external_flat_alternative_and_hierarchy(self):
        self.assertEqual(["root"], children(self.taxonomy))
        self.assertEqual(["child"], children(self.taxonomy, "root"))
        self.assertEqual(["child", "root"], ancestors(self.taxonomy, "leaf"))
        self.taxonomy["categories"] = [self.category("renamed"), self.category("other")]
        self.assertEqual(["renamed", "other"], children(self.taxonomy))
        self.taxonomy["categories"].append(self.category("new", "renamed"))
        self.assertEqual(["renamed"], ancestors(self.taxonomy, "new"))
        with self.assertRaises(TaxonomyError):
            ancestors(self.taxonomy, "root")

    def test_schema_rejections(self):
        for change in (
            lambda t: t.update(contract_version="2"),
            lambda t: t.update(cardinality="MANY"),
            lambda t: t.update(extra=True),
            lambda t: t.update(categories=[]),
            lambda t: t["categories"][0].update(id="bad\n"),
            lambda t: t["categories"][0].update(definition=12),
            lambda t: t["categories"][0].update(examples=[{"id": "x", "description": "a"}, {"id": "x", "description": "b"}]),
            lambda t: t["categories"].append(copy.deepcopy(t["categories"][0])),
            lambda t: t["categories"][0].update(parent_id="missing"),
            lambda t: t["categories"][0].update(parent_id="root"),
            lambda t: t["categories"][0].update(parent_id="leaf"),
            lambda t: t["categories"][0].update(definition="\ud800"),
        ):
            with self.subTest(change=change):
                value = copy.deepcopy(self.taxonomy)
                change(value)
                with self.assertRaises(TaxonomyError):
                    validate_taxonomy(value)

    def test_resource_bounds(self):
        t = copy.deepcopy(self.taxonomy)
        t["categories"] = [self.category(str(i), str(i - 1) if i else None) for i in range(64)]
        validate_taxonomy(t)
        t["categories"].append(self.category("64", "63"))
        with self.assertRaises(TaxonomyError):
            validate_taxonomy(t)
        t["categories"] = [self.category(str(i)) for i in range(1000)]
        validate_taxonomy(t)
        t["categories"].append(self.category("1000"))
        with self.assertRaises(TaxonomyError):
            validate_taxonomy(t)
        t["categories"] = [self.category("one")]
        t["categories"][0]["inclusion"] = ["x"] * 100
        validate_taxonomy(t)
        t["categories"][0]["inclusion"].append("x")
        with self.assertRaises(TaxonomyError):
            validate_taxonomy(t)
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / "large.json"
            raw = FIXTURE.read_bytes()
            p.write_bytes(raw + b" " * (MAX_BYTES - len(raw)))
            self.assertEqual(self.taxonomy, load_taxonomy(p))
            p.write_bytes(b" " * (MAX_BYTES + 1))
            with self.assertRaises(TaxonomyError):
                load_taxonomy(p)

    def test_duplicate_keys_and_bad_json(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / "taxonomy.json"
            for raw in (b'{"a":"1","a":"2"}', b'{"a":', b'{"a":NaN}', b'\xff'):
                p.write_bytes(raw)
                with self.subTest(raw=raw), self.assertRaises(TaxonomyError):
                    load_taxonomy(p)

    def test_rejects_numbers_during_parsing(self):
        numbers = (b"42", b"1.5", b"1" * 5000, b"1e9999", b"NaN", b"Infinity", b"-Infinity")
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / "taxonomy.json"
            for number in numbers:
                p.write_bytes(b'{"x":' + number + b'}')
                with self.subTest(number=number[:20]), self.assertRaisesRegex(TaxonomyError, "numbers are not permitted"):
                    load_taxonomy(p)

            taxonomy = copy.deepcopy(self.taxonomy)
            taxonomy["taxonomy_id"] = "123"
            taxonomy["categories"][0]["definition"] = "1.5 1e9999 NaN Infinity"
            p.write_text(json.dumps(taxonomy), encoding="utf-8")
            self.assertEqual(taxonomy, load_taxonomy(p))

    def test_canonical_vector_and_registry_conflict(self):
        self.assertEqual("48dfc6a0962901250cb5e56e0db1faf4988011bc871fb534f6684af3d7978725", content_hash(self.taxonomy))
        taxonomy = {"contract_version": "1", "taxonomy_id": "x", "version": "1", "cardinality": "SINGLE", "categories": [self.category("a")]}
        expected = b'{"cardinality":"SINGLE","categories":[{"counterexamples":[],"decision_guidance":[],"definition":"Synthetic root","evidence_requirements":[],"examples":[],"exclusion":[],"id":"a","inclusion":[],"parent_id":null}],"contract_version":"1","taxonomy_id":"x","version":"1"}'
        self.assertEqual(expected, canonical_bytes(taxonomy))
        self.assertEqual(hashlib.sha256(expected).hexdigest(), content_hash(taxonomy))
        reordered = json.loads(json.dumps(taxonomy, sort_keys=True))
        self.assertEqual(content_hash(taxonomy), content_hash(reordered))
        registry = {}
        original = register_taxonomy(taxonomy, registry)
        self.assertEqual(original, register_taxonomy(reordered, registry))
        taxonomy["categories"][0]["definition"] = "different"
        self.assertNotEqual(original, content_hash(taxonomy))
        with self.assertRaises(TaxonomyError):
            register_taxonomy(taxonomy, registry)
        self.assertEqual(original, registry[("x", "1")])
        taxonomy["version"] = "2"
        register_taxonomy(taxonomy, registry)

    def test_unicode_and_array_order_are_preserved(self):
        value = copy.deepcopy(self.taxonomy)
        value["categories"][0]["definition"] = "café ภาษาไทย"
        self.assertIn("café ภาษาไทย".encode(), canonical_bytes(value))
        before = content_hash(value)
        value["categories"].reverse()
        self.assertNotEqual(before, content_hash(value))


if __name__ == "__main__":
    unittest.main()
