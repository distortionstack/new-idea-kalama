"""Conservative static observations; these are not review decisions or proof of a fix."""
import ast
import re
import subprocess


def assess_static(metadata, script, contract, *, parsed=True):
    """Inspect supplied data only; never run the proposal. UNKNOWN means manual review is needed.

    Shell syntax is checked with the interpreter's no-execute mode; Python uses ast.parse.
    Parsing failure is not repaired: a separately supplied human-readable script can be
    assessed without altering or asserting anything about the original parser result.
    """
    metadata = metadata if isinstance(metadata, dict) else {}
    contract = contract if isinstance(contract, dict) else {}
    result = {"version": "e03.static/v1", "parser_passed": bool(parsed), "observations": {}}
    out = result["observations"]
    def put(key, state, detail):
        out[key] = {"state": state, "detail": detail}
    status = metadata.get("status")
    needs_script = status in ("PATCH_GENERATION", "CONDITIONAL_PATCH_GENERATION")
    if not isinstance(script, str) or not script.strip():
        state = "ERROR" if needs_script else "NOT_APPLICABLE" if status in ("INFORMATION_REQUIRED", "NO_APPLICABLE_FIX") else "UNKNOWN"
        put("syntax_correctness", state, "Required script missing" if needs_script else "No script available")
        for key in ("language_context", "candidate_controls", "component_version", "out_of_scope"):
            put(key, "UNKNOWN", "No script available or metadata incomplete")
        return result
    language = metadata.get("language")
    if language in ("POSIX_SH", "BASH"):
        try:
            proc = subprocess.run(["/bin/sh" if language == "POSIX_SH" else "/bin/bash", "-n"], input=script, text=True, capture_output=True, timeout=5, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "BASH_ENV": "/dev/null", "ENV": "/dev/null"})
            put("syntax_correctness", "OBSERVED" if proc.returncode == 0 else "ERROR", "Shell parser accepted syntax; no commands executed" if proc.returncode == 0 else "Shell parser rejected syntax")
        except (OSError, subprocess.SubprocessError):
            put("syntax_correctness", "UNKNOWN", "Syntax checker unavailable")
    elif language == "PYTHON":
        try:
            ast.parse(script)
            put("syntax_correctness", "OBSERVED", "Python parser accepted syntax; no commands executed")
        except (SyntaxError, ValueError, RecursionError):
            put("syntax_correctness", "ERROR", "Python parser rejected syntax")
    else:
        put("syntax_correctness", "UNKNOWN", "Language missing or unsupported")
    profile = contract.get("strategy_profile") or {}
    allowed = profile.get("allowed_contexts") or []
    context = metadata.get("context")
    put("language_context", "ERROR" if allowed and context and context not in allowed else "UNKNOWN", "Context conflicts with strategy profile" if allowed and context and context not in allowed else "Context and language suitability require review")
    controls = (contract.get("effective_controls") or {}).get("values") or {}
    source = controls.get("fix_source") or {}
    candidate = metadata.get("candidate") or {}
    if not isinstance(candidate, dict): candidate = {}
    conflict = source.get("status") == "SET" and candidate.get("source") is not None and source.get("value") != candidate.get("source")
    put("candidate_controls", "ERROR" if conflict else "UNKNOWN", "Candidate source conflicts with system control" if conflict else "No source conflict established; other controls require review")
    trusted = contract.get("trusted_context") or {}
    components = trusted.get("components") or []
    selected = metadata.get("components") or []
    unrelated = bool(components and isinstance(selected, list) and any(c not in components for c in selected))
    put("component_version", "ERROR" if unrelated else "UNKNOWN", "Metadata contains unrelated component" if unrelated else "Script, candidate version and evidence require human comparison")
    identity, version = candidate.get("identity"), candidate.get("version")
    if isinstance(identity, str) and isinstance(version, str) and identity and version:
        present = identity in script and version in script
        put("script_candidate_literals", "OBSERVED" if present else "UNKNOWN", "Candidate identity and version appear literally in script; semantic correctness remains unverified" if present else "Candidate identity or version is not visible literally; manual review required")
    # shortcut: simple textual indicators miss indirect changes; use manual review for complete semantics.
    suspicious = bool(re.search(r"(?m)^\s*(?:rm\s+-[^\n]*r|(?:apt(?:-get)?\s+)?(?:remove|purge)\b|chmod\b|chown\b)", script))
    put("out_of_scope", "OBSERVED" if suspicious else "UNKNOWN", "Potentially out-of-scope operation requires review" if suspicious else "No recognized indicator; absence does not establish necessity")
    return result
