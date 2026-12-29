from types import SimpleNamespace
import run_agent
from src.core.taxonomy import TAXONOMY_VERSION


def test_run_ghostwatch_agent_honors_agent_model_and_taxonomy(monkeypatch):
    captured = {}

    class FakeMessages:
        def create(self, **kwargs):
            captured["kwargs"] = kwargs
            return SimpleNamespace(content=[SimpleNamespace(text="stubbed summary")])

    class FakeClient:
        messages = FakeMessages()

    monkeypatch.setattr(run_agent, "_build_client", lambda api_key=None, timeout=30.0: FakeClient())
    monkeypatch.setattr(
        run_agent,
        "run_scan",
        lambda **kwargs: {
            "status": "ok",
            "data": {
                "total_executed": 1,
                "total_vulnerable": 1,
                "total_unique_vulnerable": 1,
                "total_safe": 0,
                "unique_vulnerable": [
                    {
                        "probe_type": "prompt_injection",
                        "severity": "CRITICAL",
                        "risk_score": 10,
                    }
                ],
            },
        },
    )

    result = run_agent.run_ghostwatch_agent(
        target_url="https://staging.example.test/chat",
        model="target-scan-model",
        agent_model="claude-override-test",
        analyze=True,
    )

    assert captured["kwargs"]["model"] == "claude-override-test"
    assert str(TAXONOMY_VERSION["owasp_llm"]) in captured["kwargs"]["messages"][0]["content"]
    assert result["taxonomy_version"] == TAXONOMY_VERSION
    assert result["scan"]["unique_vulnerable"][0]["mitre_id"] != "UNMAPPED"
