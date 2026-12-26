"""Template semantics for a dependency-manifest change."""

from .base import make_template


DEPENDENCY_CHANGE_TEMPLATE = make_template(
    strategy="DEPENDENCY_CHANGE",
    summary="Compose a manifest- and compatibility-bound dependency remediation script without silently changing the dependency graph.",
    factual_evidence=(
        "Bind the component name and ecosystem to source manifests, declared constraints, and the dependency graph.",
        "Use registry metadata only when it is linked to dependency coordinates and carries source provenance.",
        "Keep lockfile state, direct/transitive edges, build-system context, and vulnerability mapping as separately cited facts.",
    ),
    unknowns=(
        "Request missing component ecosystem, manifest, lockfile, dependency edge, or constraint evidence.",
        "Do not claim a resolved graph, successful build, runtime compatibility, or installability from registry metadata alone.",
    ),
    component_origin=(
        "Require COMPONENT_ORIGIN to identify a source dependency and manifest; an artifact found in an image is not proof of a source edge.",
    ),
    fix_source=(
        "FIX_SOURCE must use authoritative registry, vendor, or repository metadata linked to the declared coordinates.",
    ),
    fix_selection_policy=(
        "FIX_SELECTION_POLICY applies explicit compatibility, lockfile, branch, and no-major-upgrade constraints; the LLM must explain candidate selection and never silently choose among candidates.",
    ),
    ecosystem_context=(
        "Record the build ecosystem, build system, source root, manifest, lockfile, and repository context separately.",
        "This approved template currently supports Maven/Java source-build context; keep direct and transitive semantics explicit.",
    ),
    supporting_patch_actions=(
        "Review manifest constraints and dependency edges, resolve candidate impact, and draft manifest/lockfile changes for human review.",
        "Include build, dependency-resolution, and test commands only as bounded, non-executed review material under PATCH_COMMAND_GENERATION.",
    ),
    compatibility_constraints=(
        "Require component identity, ecosystem, and source manifest; use dependency constraints, lockfiles, graph edges, and build-system context when available, otherwise make the script inspect or resolve them before changing source.",
        "Reject a candidate when lockfile, direct/transitive edge, build system, or no-major-upgrade compatibility is conflicting or unverified; do not invent a graph or constraint.",
    ),
    manual_review=(
        "Human review must confirm the dependency edge, compatibility policy, target constraint, and lockfile impact before execution.",
        "Human review must inspect the generated script and every supporting command before any separate execution workflow.",
    ),
    strategy_instructions=(
        "Keep missing manifest, lockfile, and transitive-edge evidence visible as unresolved compatibility facts.",
    ),
    compatible_origins=("source-manifest", "dependency", "application-source"),
    compatible_ecosystems=("maven", "java"),
    required_context_keys=("dependency_coordinates",),
    required_fields=(
        "component.name",
        "component.ecosystem",
        "component.installed_version",
        "component.purl",
        "dependency.manifests",
    ),
    optional_fields=(
        "dependency.constraints",
        "dependency.lockfiles",
        "dependency.graph_ref",
        "build.build_system",
        "build.dependency_files",
        "constraints.compatibility",
    ),
    command_requirements=(
        "Require a candidate-bound manifest or lockfile edit command plus dependency-resolution and validation commands for human review.",
        "Separate commands that mutate source from commands that only resolve or test the graph.",
    ),
    information_requirements=(
        "Request the manifest, lockfile, direct/transitive edge, build system, and compatibility constraint that are absent or conflicting.",
    ),
)


__all__ = ["DEPENDENCY_CHANGE_TEMPLATE"]
