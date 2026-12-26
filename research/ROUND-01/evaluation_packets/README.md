# Offline integration evaluation packets

`viper/` and `self_patch/` are E05 packets created from the corresponding explicitly synthetic integration prompts in `../prompts/`. They are not ENV-01–ENV-30 case results and contain no model response. `automatic.received` is false, `parsed` and `validation` are null, and all human assessment lists are empty: independent human review is PENDING. Do not count these unattempted inferences as parsing or validation failures.

E03's `static.parser_passed: false` is its no-parsed-input sentinel; with no response it is not evidence of an attempted or failed parse. Static observations are UNKNOWN. E05 `verify_record` verifies each packet's schema, checklist, E01 artifact bindings and hashes. E04 definitions remain unchanged; these integration-only packets are not experimental inference measurements.
