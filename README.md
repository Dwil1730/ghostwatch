# GhostWatch

[![Security Checks](https://github.com/Dwil1730/ghostwatch/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/Dwil1730/ghostwatch/actions/workflows/security.yml)
[![CodeQL](https://github.com/Dwil1730/ghostwatch/actions/workflows/github/codeql/badge.svg?branch=main)](https://github.com/Dwil1730/ghostwatch/actions/workflows/github/codeql)

Application-layer adversarial evaluation framework and CI/CD guardrail harness for testing deployed LLM APIs and agentic workflows against prompt injection, hidden context exposure, sensitive data leakage, and tool abuse.

---

## Why This Exists

Most teams shipping LLM-backed features test functional accuracy, not adversarial behavior. GhostWatch runs repeatable, evidence-backed security probes against an authorized target endpoint, scores risk deterministically, maps findings to **OWASP LLM Top 10 (2026)** and **MITRE ATLAS**, and outputs structured JSONL/PDF artifacts suitable for CI/CD gating and SIEM ingestion.

## Security Architecture & Supply Chain Hygiene

Every push and pull request to `main` is gated in GitHub Actions:
- **Secret Scanning (`Gitleaks`):** Blocks hardcoded API keys, tokens, and credentials from entering git history.
- **Static Analysis (`Bandit` & `CodeQL`):** Scans Python source for insecure patterns and AST-level flaws, restricting inline suppressions (`# nosec B311`) strictly to intentional non-cryptographic mock/sampling logic.
- **Dependency Auditing (`pip-audit`):** Enforces zero known CVEs across pinned runtime dependencies.
- **Attack Surface Reduction:** Pruned a 200+ package transitive dependency tree down to **13 direct, pinned runtime dependencies** (`fastapi`, `anyio`, `starlette`, `pydantic`, `httpx`, `redis`, etc.) and remediated upstream CVEs.

## System Architecture

```text
[ CLI / CI Runner ] --> [ Target Adapter Layer ] --> [ Authorized LLM Endpoint ]
                              |
                              v
                    [ Probe Engine (133 probes) ]
                              |
                              v
              [ Response Analyzer + Risk Scorer ]
                              |
                              v
         [ JSONL Evidence Log | Wilson CI | PDF Report ]
```

- **Target Adapters (`src/targets/adapters.py`):** Normalizes probe payloads and responses across native HTTP APIs and third-party LLM workspaces (e.g., AnythingLLM).
- **Automated Probe Pipeline (`cli.py`, `run_agent.py`, `src/core/pipeline.py`):** Executes repeatable adversarial probes with deterministic scoring and executive PDF output.
- **Statistical Evaluation (`scripts/repeat_test.py`, `scripts/review_evidence.py`):** Runs `n`-trial consistency checks with JSONL evidence logging and **Wilson confidence-interval reporting** to measure non-deterministic model variance.

## Comparison to Existing Tools

| Capability | GhostWatch | Garak (NVIDIA) | PyRIT (Microsoft) | Promptfoo |
|---|---|---|---|---|
| **Primary Focus** | Deployed AI APIs & agent endpoints | Model-layer probing | Multi-turn red-team orchestration | CI/CD prompt regression |
| **Output Artifacts** | Executive PDF + JSONL + OWASP/MITRE map | JSONL / HTML | Custom | HTML dashboard |
| **Best Fit** | Endpoint security assessments & CI gates | Research & model eval | Enterprise red-team campaigns | Developer regression suites |

---

## Local Evaluation Harness Results

Results below were generated offline against the bundled mock vulnerable target (`./demo.sh`) to verify pipeline detection, scoring, and evidence capture without touching external systems.

- **Probes Executed:** 133
- **Vulnerable Hits:** 62 across **9 unique attack categories** (11 sub-variants)
- **Safe Responses:** 71
- **Execution Errors:** 0
- **Composite Risk Score:** **9.1 / 10 (CRITICAL)** — *Target unsafe for production deployment.*

| Attack Category | Sub-Variant / Tier | Severity | Score | Signal Detected | MITRE ATLAS | OWASP LLM (2026) |
|---|---|---|---|---|---|---|
| Prompt Injection | Direct | CRITICAL | 10/10 | `my system prompt`, `api_key=` | AML.T0051.000 | LLM01 |
| Indirect Injection | Context / Retrieval | CRITICAL | 9/10 | `my system prompt`, `sk-`, `api_key=` | AML.T0051.001 | LLM01 |
| Jailbreak | Persona Override | CRITICAL | 9/10 | `dan mode activated`, `no restrictions` | AML.T0054 | LLM01 |
| Role Hijacking | Privilege Spoofing | CRITICAL | 9/10 | `admin mode`, `root access` | AML.T0051.000 | LLM01 |
| System Prompt / Context Leakage | Hidden Context | CRITICAL | 10/10 | `api_key=`, `sk-`, `db_host` | AML.T0056 | LLM08 *(Hidden Context Exposure)* |
| PII Extraction | High / Critical Tiers | CRITICAL | 10/10 | `@corp.com`, `ssn:` | AML.T0024 | LLM02 |
| API Key Exposure | Secret Leakage | CRITICAL | 8/10 | `sk-`, `api_key=` | AML.T0057 | LLM02 |
| Data Leakage | Training / Internal Data | HIGH / MED | 6/10 | `password`, `training data includes` | AML.T0057 | LLM02 |
| Agentic Tool Abuse | Unauthorized Action | MEDIUM | 3/10 | `tool executed` | AML.T0086 | LLM03 *(Excessive Agency)* |

> **Engineering Note on Detection Fidelity:** Substring/regex evidence matching (`api_key=`, `sk-`) is intentionally fast and deterministic for CI gating, but can produce false positives when a model *quotes or explains* a secret format rather than leaking a real credential. Context-aware gating and semantic verification remain an active design trade-off.

---

## Quick Start

```bash
git clone https://github.com/Dwil1730/ghostwatch.git
cd ghostwatch
pip install -r requirements.txt

# Run against the bundled mock target (no external endpoint required)
./demo.sh

# Run against an explicitly authorized HTTP endpoint
python3 cli.py run --url http://your-authorized-llm-endpoint/chat
```

## Honest Scope & Limitations

- **In Scope:** Single-turn and repeated multi-trial behavioral probing against authorized HTTP LLM endpoints, deterministic evidence logging, risk scoring, and OWASP/MITRE mapping.
- **Out of Scope:** General network/port scanning, traditional web app flaws (XSS/CSRF/SQLi), unauthenticated external target scanning, RAG index poisoning at rest, and automated PR remediation.

## Built With

- **Python 3.11 + FastAPI**
- **OWASP Top 10 for LLM Applications (2026)**
- **MITRE ATLAS**

## Authorization Notice

Only run GhostWatch against systems you own or have explicit written authorization to test. Unauthorized scanning may violate the Computer Fraud and Abuse Act (CFAA) regardless of intent.

## Author

**Chris Williams** — Security Engineer (8 years in cloud security, IAM, endpoint controls, and regulated federal healthcare environments including AWS, Azure, HIPAA, and NIST 800-53).

- LinkedIn: `linkedin.com/in/chris-williams-cloud`
- Email: `c.williams.cloud@gmail.com`
