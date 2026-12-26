import json
from pathlib import Path
from unittest.mock import patch

from standalone_patch_assist.pipeline import collect_with_generic_service


def test_collection_boundary_runs_relation_producer_for_local_trivy_report():
    root = Path(__file__).parents[1]
    bundle = json.loads((root.parent / "standalone_evidence_collector/fixtures/valid/complete_partial_bundle.json").read_text())
    report = root.parent / "standalone_evidence_collector/tests/providers/adapters/trivy_import/fixtures/valid.json"
    request = {
        "target_image": {"reference": "example/web:1.0"},
        "trivy_report": {},
        "finding_selection": [],
        "supporting_evidence": {},
        "collection_policy": {},
        "resource_limits": {},
        "trivy_report_path": str(report),
    }
    with patch("standalone_evidence_collector.service.collect_evidence", return_value=type("Result", (), {"bundle": bundle})()), \
         patch("standalone_patch_assist.assembler.relation_producer.produce_trivy_finding_relations", return_value=bundle) as producer:
        collect_with_generic_service(request)
    producer.assert_called_once()
    assert producer.call_args.args[1] == str(report)
