"""Replay preserved Collector bundles without executing remediation."""
import hashlib
import importlib.metadata
import json
from pathlib import Path

from standalone_patch_assist.config import PromptConfig
from standalone_patch_assist.pipeline import compose_validated_bundle, write_generation_outputs

ROOT = Path(__file__).resolve().parents[3]
ARTIFACTS = ROOT / "standalone_patch_assist/artifacts"
OUT = Path(__file__).resolve().parent
EXPECTED = {
    "B01_PACKAGE_CHANGE": "4691db6cf70bb3320a905f9661d8cb163f0d9f343cf0623bb31981a4acecfbd4",
    "B02_ARTIFACT_REPLACEMENT": "dd728c2a7b3a63753cf05f039a4d9aaff79950acc7f4c2568861f3e199336e3c",
    "B03_DEPENDENCY_CHANGE": "065645b8ee2ceb62ad14769ef34debe857c295110b9f1a07998e3503bf746b35",
}
BEFORE_DESCRIPTOR_CHARS = {"B01_PACKAGE_CHANGE": 28677, "B02_ARTIFACT_REPLACEMENT": 23632, "B03_DEPENDENCY_CHANGE": 30313}

def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n")

def prompt_metrics(prompt):
    metrics = {"character_count": len(prompt), "estimated_token_count": None,
               "tokenizer_name": "tiktoken o200k_base", "tokenizer_version": None,
               "token_count_status": "unavailable"}
    try:
        import tiktoken
        metrics["tokenizer_version"] = importlib.metadata.version("tiktoken")
        metrics["estimated_token_count"] = len(tiktoken.get_encoding("o200k_base").encode(prompt, disallowed_special=()))
        metrics["token_count_status"] = "reference estimate"
    except Exception:
        pass
    return metrics

def main():
    manifest = {}
    sizes = {}
    for case, expected in EXPECTED.items():
        source = ARTIFACTS / "ec-fix-01" / case / "evidence_bundle.json"
        raw = source.read_bytes()
        bundle = json.loads(raw)
        canonical = json.dumps(bundle, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
        if digest != expected:
            raise ValueError(f"canonical evidence hash mismatch: {case}")
        controls = json.loads((ARTIFACTS / "next-01/after" / case / "effective_controls.json").read_text())
        strategy = case.split("_", 1)[1]
        result = compose_validated_bundle(bundle, PromptConfig(strategy=strategy, max_prompt_chars=64_000), {k: v["value"] for k, v in controls.items()})
        directory = OUT / case
        write_generation_outputs(directory, bundle, result)
        write(directory / "effective_controls.json", result.effective_controls)
        write(directory / "contract_configuration.json", result.formatted.get("contract_config", {}))
        sizes[case] = prompt_metrics((directory / "final_prompt.txt").read_text(encoding="utf-8"))
        sizes[case]["before_descriptor_character_count"] = BEFORE_DESCRIPTOR_CHARS[case]
        manifest[case] = {"source": str(source.relative_to(ROOT)), "raw_file_sha256": hashlib.sha256(raw).hexdigest(), "canonical_sha256": digest}
    write(OUT / "input_manifest.json", {"raw_serialization": "file bytes", "canonical_serialization": "UTF-8 json.dumps(ensure_ascii=False, sort_keys=True, separators=(',', ':'))", "cases": manifest})
    write(OUT / "prompt_sizes.json", {"description": "Token counts are reference estimates, not universal model-specific counts; unavailable metrics do not affect generation.", "cases": sizes})

if __name__ == "__main__":
    main()
