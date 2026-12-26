"""Template semantics for an operating-system package change."""

from .base import make_template


PACKAGE_CHANGE_TEMPLATE = make_template(
    strategy="PACKAGE_CHANGE",
    summary="Compose an evidence-backed operating-system package remediation script while keeping execution approval with a human.",
    factual_evidence=(
        "Bind the vulnerability fixed versions to the observed component name, ecosystem, and installed version.",
        "Bind package manager and repository identity to the target distribution, release branch, architecture, and ownership evidence.",
        "Keep repository availability, package ownership, and vulnerability-to-package mapping as separately cited facts.",
    ),
    unknowns=(
        "Request missing package identity, ecosystem, installed version, manager, repository, or fixed-version evidence.",
        "Do not treat a scanner fixed version as proof of installability, transaction closure, post-change state, or runtime success.",
    ),
    component_origin=(
        "Require COMPONENT_ORIGIN to identify an OS package or system package and keep the scanner finding separate from package ownership.",
    ),
    fix_source=(
        "FIX_SOURCE must name the authoritative package repository or vendor metadata and retain provenance for every candidate.",
    ),
    fix_selection_policy=(
        "FIX_SELECTION_POLICY applies explicit branch, trust, architecture, network, and upgrade constraints; the LLM must explain candidate selection and never silently resolve competing candidates.",
    ),
    ecosystem_context=(
        "Record package ecosystem, distribution release, manager, architecture, repository branch, and network policy as separate context.",
        "Support Debian/Ubuntu, Alpine, and RPM-family contexts only when the collected manager and repository evidence agree.",
    ),
    supporting_patch_actions=(
        "Compare installed and candidate package metadata, inspect ownership and branch compatibility, and draft a transaction plan for human review.",
        "Include package-manager commands only as bounded, non-executed review material under PATCH_COMMAND_GENERATION.",
    ),
    compatibility_constraints=(
        "Require package identity, fixed versions, ecosystem, and installed version; use manager and repository context when available, otherwise make the script detect or query them before changing state.",
        "Reject a candidate when architecture, release branch, trust, or repository applicability is conflicting or unverified; do not let missing optional metadata become an invented fact.",
    ),
    manual_review=(
        "Human review must confirm the selected candidate and package-manager, branch, trust, architecture, and rollback controls before execution.",
        "Human review must inspect the generated script and every supporting command before any separate execution workflow.",
    ),
    strategy_instructions=(
        "Keep candidates grouped by release branch and expose branch conflicts instead of resolving them.",
    ),
    compatible_origins=("os-package", "package", "system-package"),
    compatible_ecosystems=("debian", "ubuntu", "alpine", "apk", "rpm", "rhel", "centos", "fedora", "redhat"),
    required_context_keys=("package_identity",),
    required_fields=(
        "vulnerability.fixed_versions",
        "component.name",
        "component.ecosystem",
        "component.installed_version",
        "environment.os",
    ),
    optional_fields=(
        "component.purl",
        "environment.distribution",
        "package_management.manager",
        "package_management.repositories",
        "package_management.available_versions",
        "constraints.compatibility",
    ),
    command_requirements=(
        "Require a candidate-bound package query or transaction command with its target, branch, and expected evidence.",
        "Require a separate post-change package-state and runtime-validation command proposal when applicable.",
    ),
    information_requirements=(
        "Request the package manager, repository branch, architecture, ownership, and candidate availability that are absent or conflicting.",
    ),
)


__all__ = ["PACKAGE_CHANGE_TEMPLATE"]
