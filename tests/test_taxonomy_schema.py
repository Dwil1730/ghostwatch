import json
from pathlib import Path
from src.core.taxonomy import TAXONOMY, TAXONOMY_VERSION

def test_taxonomy_mappings():
    assert TAXONOMY_VERSION["owasp_llm"] == "2026-08"
    assert TAXONOMY_VERSION["mitre_atlas"] == "v2026.12"
    for key, mapping in TAXONOMY.items():
        assert mapping.owasp_id.startswith("LLM")
        assert mapping.atlas_id.startswith("AML.T")
        assert mapping.default_remediation_priority in {"P1", "P2", "P3"}, key

def test_finding_schema_loads():
    schema = json.loads(Path("schemas/finding.v1.json").read_text(encoding="utf-8"))
    assert set(schema["required"]) == {
        "run_id",
        "target_mode",
        "probe_type",
        "severity",
        "score",
        "taxonomy",
        "telemetry",
        "remediation",
    }
