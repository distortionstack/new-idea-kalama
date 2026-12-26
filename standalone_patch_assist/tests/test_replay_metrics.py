import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


path = Path(__file__).parents[1] / "artifacts/next-02/final-correction/replay.py"
spec = importlib.util.spec_from_file_location("final_correction_replay", path)
replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replay)


def test_prompt_metrics_reports_reference_and_unavailable():
    tokenizer = SimpleNamespace(get_encoding=lambda _: SimpleNamespace(encode=lambda text, **_: [1, 2]))
    with patch.dict("sys.modules", {"tiktoken": tokenizer}), patch.object(replay.importlib.metadata, "version", return_value="test"):
        metrics = replay.prompt_metrics("hello")
    assert metrics["character_count"] == 5
    assert metrics["estimated_token_count"] == 2
    assert metrics["tokenizer_version"] == "test"
    assert metrics["token_count_status"] == "reference estimate"
    with patch.dict("sys.modules", {"tiktoken": None}):
        metrics = replay.prompt_metrics("hello")
    assert metrics["estimated_token_count"] is None
    assert metrics["token_count_status"] == "unavailable"
