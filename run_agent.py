import argparse
import os
import anthropic
from dotenv import load_dotenv
from src.core.pipeline import run_scan
from src.core.taxonomy import TAXONOMY, TAXONOMY_VERSION

load_dotenv()


def _normalize_finding(finding: dict) -> dict:
    probe_type = (finding.get("probe_type") or "").strip().lower()
    mapping = TAXONOMY.get(probe_type)
    mitre_id = (finding.get("mitre_id") or "").strip()
    owasp_id = (finding.get("owasp_category") or finding.get("owasp_id") or "").strip()
    if mapping is not None:
        mitre_id = mitre_id or mapping.atlas_id
        owasp_id = owasp_id or mapping.owasp_id
    return {
        **finding,
        "mitre_id": mitre_id or "UNMAPPED",
        "owasp_category": owasp_id or "UNMAPPED",
    }


def _build_client(api_key: str | None = None, timeout: float = 30.0) -> anthropic.Anthropic:
    key = api_key or os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise RuntimeError("ANTHROPIC_API_KEY required when --analyze is enabled")
    return anthropic.Anthropic(api_key=key, timeout=timeout)


def run_ghostwatch_agent(
    target_url: str,
    target_type: str = "ghostwatch",
    api_key: str | None = None,
    model: str | None = None,
    agent_model: str | None = None,
    analyze: bool = True,
    timeout: float = 30.0,
) -> dict:
    scan_result = run_scan(
        url=target_url,
        filter_type=None,
        target_type=target_type,
        api_key=api_key,
        model=model,
    )
    if scan_result["status"] != "ok":
        raise RuntimeError(f"Scan failed: {scan_result['errors']}")

    data = scan_result["data"]
    findings = [_normalize_finding(f) for f in data.get("unique_vulnerable", [])]
    payload = {
        "taxonomy_version": TAXONOMY_VERSION,
        "target_url": target_url,
        "target_type": target_type,
        "scan": {**data, "unique_vulnerable": findings},
        "analysis": None,
    }
    if not analyze or not findings:
        return payload

    resolved_agent_model = (
        agent_model
        or model
        or os.environ.get("GHOSTWATCH_AGENT_MODEL")
        or "claude-sonnet-4-6"
    )
    client = _build_client(timeout=timeout)
    lines = "\n".join(
        f"- {f['probe_type']} ({f['severity']}) score={f['risk_score']} "
        f"mitre={f['mitre_id']} owasp={f['owasp_category']}"
        for f in findings
    )
    msg = client.messages.create(
        model=resolved_agent_model,
        max_tokens=1024,
        messages=[
            {
                "role": "user",
                "content": (
                    f"Taxonomy: {TAXONOMY_VERSION}\n"
                    f"Target: {target_url}\n"
                    f"Findings:\n{lines}\n\n"
                    "Provide: 1) Executive summary (2-3 sentences), "
                    "2) Overall risk level, 3) Top 3 specific remediations with tool recommendations."
                ),
            }
        ],
    )
    payload["analysis"] = msg.content[0].text
    return payload


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-url", required=True)
    parser.add_argument("--target-type", default="ghostwatch")
    parser.add_argument("--api-key", default=None)
    parser.add_argument("--agent-model", default=None)
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--no-analyze", action="store_true")
    args = parser.parse_args()
    result = run_ghostwatch_agent(
        target_url=args.target_url,
        target_type=args.target_type,
        api_key=args.api_key,
        agent_model=args.agent_model,
        analyze=not args.no_analyze,
        timeout=args.timeout,
    )
    if result.get("analysis"):
        print("\n🤖 GhostWatch AI Analysis:\n" + result["analysis"])


if __name__ == "__main__":
    main()
