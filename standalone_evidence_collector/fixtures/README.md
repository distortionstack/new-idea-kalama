# Evidence Collector contract fixtures

These fixtures are immutable contract-test inputs for `EC-IMPL-01`. They do not
implement a collector or a provider. `acceptance_cases.json` is the registry for
the original `V01`–`V20` and `T01`–`T20` scenarios; each case names a concrete
JSON fixture and the deterministic rule it exercises.

The complete bundle is intentionally `PARTIAL`: a valid partial result can
publish independently valid facts while preserving timed-out and superseded
attempt history. Its `bundle_digest` is the SHA-256 of canonical JSON with only
the `bundle_digest` field omitted.
