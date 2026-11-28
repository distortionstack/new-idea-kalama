# Unified Resource Discovery third-party notices

These files preserve the upstream license and notice material observed for the
offline `tools/registry_resolver` build described in
`docs/dependencies/unified-resource-discovery-license-preflight.md`.

The `go-resolver/` files are verbatim copies from the local Go module cache or,
for the Go runtime, the installed Ubuntu package copyright file.  Their names
include the reviewed module version or pseudo-version suffix.  The accompanying
Task 6 report is the authoritative index from module/version to notice file.

This directory is prepared notice material, not proof that a wheel, container,
or resolver bundle includes it.  A release packaging step must explicitly copy
the applicable files and verify the final artifact before claiming distribution
readiness.

`packageurl-python==0.17.6` is covered by the MIT preflight recorded in the Task
6 report.  Its installed `.dist-info` directory does not contain the upstream
license file in this working environment, so its upstream MIT notice must be
added and verified when a production Python artifact is defined.

`id2url==0.1.2` is research-only and prohibited from the default distribution;
no `id2url` license text is included here.
