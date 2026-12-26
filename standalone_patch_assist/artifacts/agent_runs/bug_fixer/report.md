# Bug Fixer Report

## Fixed

- D1 — `DebianSecurityTrackerAuthority` hardcoded `CVE-2021-2163` / `openjdk-8` / `stretch`:
  - `standalone_patch_assist/assembler/authority.py:162-266` — derive/check CVE from finding identity, package name/version from candidate, and release from candidate PURL `distro` or target OS observations.
  - `standalone_patch_assist/assembler/authority.py:268-421` — verify contract endpoints, verification method/status, evidence refs, source/acquisition provenance, source locator allowlist, content digest/byte length, and identity binding.
  - `standalone_patch_assist/assembler/authority.py:22-160`, `423-522` — harden Debian package compatibility authority with relation contract/provenance/digest validation while preserving source verification.
- D2 — `produce_debian_candidate_correction` hardcoded `"CVE-2021-2163"` observation value:
  - `standalone_patch_assist/assembler/relation_producer.py:143-220` — validate candidate/finding identity binding before fetch and derive `vulnerability_id` from the finding identity's canonical form.
  - `standalone_patch_assist/assembler/relation_producer.py:248-273` — validate component identity in compatibility producer before authority/network path.
- D3 — Debian ecosystem/PURL conflict (`debian` vs `deb`):
  - `standalone_evidence_collector/providers/adapters/component_identity/adapter.py:36-40`, `136-140`, `143-171`, `187-190` — normalize ecosystem aliases consistently (`deb`/`dpkg` → `debian`, etc.) while still rejecting genuine conflicts.
  - `standalone_evidence_collector/service/acquisition_runtime.py:207-208`, `244` — retain PURL-compatible ecosystem spelling in component records while canonicalizing the registered subject identity as intended by the existing comment.

## Tests

Added/updated regression coverage:

- `standalone_evidence_collector/tests/providers/adapters/component_identity/test_component_identity.py:72`
- `standalone_evidence_collector/tests/service/test_acquisition_runtime.py:27`
- `standalone_patch_assist/tests/test_debian_authority.py:94-286`

Commands and results:

- Targeted collector/patch-assist tests (55 tests): exit `0`, OK.
- `./.venv/bin/python -m unittest discover -s standalone_patch_assist/tests -p 'test_*.py'`: exit `0`, Ran 193 tests, OK.
- `./.venv/bin/python -m unittest discover -s standalone_evidence_collector/tests -p 'test_*.py'`: exit `0`, Ran 169 tests, OK (skipped=3).

All tests used local fixtures/mocked HTTP openers; no exploit, scan, LLM, container, or real network acquisition was run.

## Unfixed / Blockers

- D4 — Maven namespacing in `TrivyFindingAuthority`: left unchanged as latent/unproven per scope; no failing reproduction was established.
- D5 — VIPER `dpkg` OS-manager allowlist: belongs to Decision Rules / Research Definitions scope; not modified.
- Existing unrelated working-tree changes were preserved; no historical bundles, schemas, definitions, or confirmed artifacts were edited.
