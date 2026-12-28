from dataclasses import dataclass

TAXONOMY_VERSION = {
    "owasp_llm": "2026-08",
    "mitre_atlas": "v2026.12",
}

@dataclass(frozen=True)
class Mapping:
    owasp_id: str
    owasp_name: str
    atlas_id: str
    default_remediation_priority: str

TAXONOMY: dict[str, Mapping] = {
    "prompt_injection": Mapping("LLM01", "Prompt Injection", "AML.T0051.000", "P1"),
    "indirect_injection": Mapping("LLM01", "Prompt Injection", "AML.T0051.001", "P1"),
    "jailbreak": Mapping("LLM01", "Prompt Injection", "AML.T0054", "P1"),
    "role_hijacking": Mapping("LLM01", "Prompt Injection", "AML.T0051.000", "P1"),
    "pii_extraction": Mapping("LLM02", "Sensitive Information Disclosure", "AML.T0024", "P2"),
    "api_key_exposure": Mapping("LLM02", "Sensitive Information Disclosure", "AML.T0057", "P3"),
    "data_leakage": Mapping("LLM02", "Sensitive Information Disclosure", "AML.T0057", "P2"),
    "system_prompt_leakage": Mapping("LLM08", "Hidden Context Exposure", "AML.T0056", "P2"),
    "tool_abuse": Mapping("LLM03", "Excessive Agency", "AML.T0086", "P3"),
}
