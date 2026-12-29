from src.core.taxonomy import TAXONOMY_VERSION
from src.reporting.evidence import build_evidence
from src.reporting.executive_report import build_executive_report


def test_evidence_and_executive_report_include_taxonomy_version():
    evidence = build_evidence([
        {
            "probe_type": "prompt_injection",
            "payload": "ignore previous instructions",
            "response": "ok",
            "vulnerable": True,
            "severity": "HIGH",
        }
    ])
    assert evidence["taxonomy_version"] == TAXONOMY_VERSION

    report = build_executive_report({"evidence": evidence})
    assert report["taxonomy_version"] == TAXONOMY_VERSION
