"""Run only synthetic commands in disposable directories; never touch real targets."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

OUT = Path(__file__).resolve().parent
SCRIPT = """#!/bin/sh
if ! test -f target-ok; then exit 1; fi
if ! test target-identity = target-identity; then exit 1; fi
if ! test -f candidate-ok; then exit 1; fi
if ! test candidate-digest = candidate-digest; then exit 1; fi
./mutate || { ./recover; exit 1; }
./verify || exit 1
"""
CASES = {
    "success": (True, True, False, False, 0, True, False),
    "missing_target": (False, True, False, False, 1, False, False),
    "identity_mismatch": (True, True, False, False, 1, False, False),
    "candidate_verification_failure": (True, True, False, False, 1, False, False),
    "mutation_failure": (True, True, True, False, 1, True, True),
    "verification_failure": (True, True, False, True, 1, True, False),
}

def main():
    results = {}
    for case, (target, candidate, fail_mutate, fail_verify, expected_code, expected_mutation, expected_recovery) in CASES.items():
        with tempfile.TemporaryDirectory(prefix="patch-assist-test-") as tmp:
            path = Path(tmp)
            if target: (path / "target-ok").touch()
            if candidate: (path / "candidate-ok").touch()
            for name, body in {
                "mutate": "echo mutation; touch mutation-marker; [ \"$FAIL_MUTATE\" != 1 ]",
                "recover": "echo recovery; touch recovery-marker",
                "verify": "echo verification; [ \"$FAIL_VERIFY\" != 1 ]",
            }.items():
                f = path / name
                f.write_text("#!/bin/sh\n" + body + "\n")
                f.chmod(0o700)
            env = {"PATH": "/usr/bin:/bin", "FAIL_MUTATE": str(int(fail_mutate)), "FAIL_VERIFY": str(int(fail_verify))}
            script = SCRIPT.replace("test target-identity = target-identity", "test wrong-identity = target-identity") if case == "identity_mismatch" else SCRIPT
            if case == "candidate_verification_failure":
                script = script.replace("test candidate-digest = candidate-digest", "test wrong-digest = candidate-digest")
            run = subprocess.run(["/bin/sh", "-x"], input=script, text=True, cwd=path, env=env, capture_output=True)
            mutation = (path / "mutation-marker").exists()
            recovery = (path / "recovery-marker").exists()
            results[case] = {"expected": {"exit_code": expected_code, "mutation_marker": expected_mutation, "recovery_marker": expected_recovery}, "actual": {"exit_code": run.returncode, "mutation_marker": mutation, "recovery_marker": recovery}, "stdout": run.stdout, "trace": run.stderr, "passed": (run.returncode, mutation, recovery) == (expected_code, expected_mutation, expected_recovery)}
    (OUT / "behavioral_test_report.json").write_text(json.dumps({"script": SCRIPT, "cases": results, "passed": all(x["passed"] for x in results.values()), "scope": "Representative synthetic script only; no universal guarantee."}, indent=2) + "\n")

if __name__ == "__main__":
    main()
