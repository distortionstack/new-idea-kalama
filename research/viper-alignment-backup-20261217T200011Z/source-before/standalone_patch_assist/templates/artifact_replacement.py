"""Template semantics for replacing a packaged artifact."""

from .base import make_template


ARTIFACT_REPLACEMENT_TEMPLATE = make_template(
    strategy="ARTIFACT_REPLACEMENT",
    summary="Compose an artifact replacement remediation script from identity, source, integrity, placement, and compatibility evidence.",
    factual_evidence=(
        "Bind component name and installed version to exact artifact reference, source, digest, media type, placement, and runtime role.",
        "Treat published checksum metadata, signatures, and locally computed bytes as separate facts linked to content identities.",
        "Keep artifact identity separate from the advisory or scanner finding that motivates the proposal.",
    ),
    unknowns=(
        "Request missing artifact reference, source, digest, media type, bytes, placement, ownership, or compatibility evidence.",
        "A published checksum without locally available bytes is not content verification.",
    ),
    component_origin=(
        "Require COMPONENT_ORIGIN to identify an artifact or binary artifact and distinguish it from a package-manager record.",
    ),
    fix_source=(
        "FIX_SOURCE must name an authoritative vendor, registry, repository, or explicitly supplied source with provenance and trust state.",
    ),
    fix_selection_policy=(
        "FIX_SELECTION_POLICY applies explicit source, distribution, architecture, integrity, and compatibility constraints; the LLM must explain candidate selection and never silently select a distribution.",
    ),
    ecosystem_context=(
        "Record artifact ecosystem, format, version, runtime, architecture, deployment path, and installation placement as separate facts.",
    ),
    supporting_patch_actions=(
        "Compare source metadata and local bytes, verify digest/signature evidence, prepare a placement and rollback plan, and draft replacement commands for human review.",
        "Include acquisition, integrity-check, replacement, and validation commands only as bounded, non-executed review material under PATCH_COMMAND_GENERATION.",
    ),
    compatibility_constraints=(
        "Require component identity, installed version, and affected placement; use artifact reference, authoritative source, digest, and runtime or binary compatibility evidence when available, otherwise make the script discover or verify them before replacement.",
        "Reject a candidate when bytes, digest/signature, media type, architecture, placement, or ownership is conflicting or unverified; never substitute guessed artifact metadata.",
    ),
    manual_review=(
        "Human review must confirm source trust, distribution, placement, rollback, and integrity acceptance criteria before execution.",
        "Human review must inspect the generated script and every supporting command before any separate execution workflow.",
    ),
    strategy_instructions=(
        "Expose unresolved source, checksum, or placement facts instead of filling them with inferred values.",
    ),
    compatible_origins=("artifact", "binary-artifact", "jar", "library"),
    compatible_ecosystems=("artifact", "maven", "java", "npm", "pypi", "python", "cargo", "rust"),
    required_context_keys=("artifact_identity",),
    required_fields=(
        "component.name",
        "component.installed_version",
        "component.locations",
    ),
    optional_fields=(
        "artifact.artifact_ref",
        "artifact.source",
        "artifact.digest",
        "artifact.format",
        "artifact.version",
        "artifact.checksum",
        "artifact.signature",
        "runtime.deployment_path",
    ),
    command_requirements=(
        "Require commands to acquire or reference the exact artifact, verify integrity, preserve rollback material, and validate placement.",
        "Keep byte verification and replacement as separate human-reviewed actions.",
    ),
    information_requirements=(
        "Request authoritative source, digest or signature evidence, artifact bytes, placement, and binary compatibility that are absent or conflicting.",
    ),
)


__all__ = ["ARTIFACT_REPLACEMENT_TEMPLATE"]
