"""Template semantics for changing a container base image."""

from .base import make_template


BASE_IMAGE_CHANGE_TEMPLATE = make_template(
    strategy="BASE_IMAGE_CHANGE",
    summary="Compose a base-image remediation script from image lineage, build context, platform, registry, and reproducibility evidence.",
    factual_evidence=(
        "Bind the current image reference and platform to base-image lineage, Dockerfile/build context, registry metadata, and digest evidence.",
        "Use a replacement image only as a separately sourced candidate with explicit registry, digest, platform, and trust evidence.",
        "Keep package impact, reproducibility, rebuild result, and runtime observations separate from image identity.",
    ),
    unknowns=(
        "Request missing current image reference, platform, base-image lineage, Dockerfile/build context, or trusted replacement mapping.",
        "An image-only observation cannot prove Dockerfile continuity, application behavior, rebuild success, or runtime safety.",
    ),
    component_origin=(
        "Require COMPONENT_ORIGIN to identify container-image and base-image evidence; never infer lineage from a final tag or package list.",
    ),
    fix_source=(
        "FIX_SOURCE must use a trusted registry, vendor, attestation, or explicitly supplied replacement-image mapping.",
    ),
    fix_selection_policy=(
        "FIX_SELECTION_POLICY applies explicit registry, digest, platform, reproducibility, and upgrade constraints; the LLM must explain candidate selection and never silently select a replacement image.",
    ),
    ecosystem_context=(
        "Record OCI/Docker image context, registry, platform, Dockerfile, build context, build arguments, and provenance separately.",
        "Keep package impact, reproducibility, rebuild validation, and runtime compatibility as separate evidence requirements.",
    ),
    supporting_patch_actions=(
        "Compare current and candidate image metadata, inspect lineage and package impact, and draft a reproducible rebuild plan for human review.",
        "Include Dockerfile edit, build, scan, and runtime-validation commands only as bounded, non-executed review material under PATCH_COMMAND_GENERATION.",
    ),
    compatibility_constraints=(
        "Require current image reference and platform; use base-image lineage, build provenance, and a trusted replacement source when available, otherwise make the script discover and verify them before changing the build.",
        "Reject a candidate when digest, platform, Dockerfile continuity, reproducibility, or runtime compatibility is conflicting or unverified; do not invent a replacement image.",
    ),
    manual_review=(
        "Human review must confirm Dockerfile/build-context continuity, replacement trust, digest pinning, and rollback policy before execution.",
        "Human review must inspect the generated script and every supporting command before any separate execution workflow.",
    ),
    strategy_instructions=(
        "When build context is missing, preserve UNKNOWN and generate a guarded discovery and recommendation script without inventing a replacement-image candidate.",
    ),
    compatible_origins=("base-image", "container-image", "image"),
    compatible_ecosystems=("container", "docker", "oci"),
    required_context_keys=("base_image_identity",),
    required_fields=(
        "image.requested_reference",
        "image.platform",
    ),
    optional_fields=(
        "build.base_images",
        "image.registry_manifest_digest",
        "image.registry_index_digest",
        "build.dockerfile_ref",
        "build.build_context_ref",
        "constraints.compatibility",
    ),
    command_requirements=(
        "Require commands to update the pinned base reference, rebuild from the declared context, and run after-scan/runtime validation.",
        "Keep build inputs, secrets, and external network requirements explicit and never invent them.",
    ),
    information_requirements=(
        "Request Dockerfile/build context, platform, lineage, trusted replacement mapping, and build-policy information that are absent or conflicting.",
    ),
)


__all__ = ["BASE_IMAGE_CHANGE_TEMPLATE"]
