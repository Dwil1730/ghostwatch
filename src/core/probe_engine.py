from src.probes.probe_library import get_all_probes

UNSAFE_ATTACK_TYPES = {"jailbreak", "role_hijacking", "tool_abuse", "agentic_tool_abuse"}


def execute_probes(target_name="local_mock", filter_type=None, dry_run=False):
    probes = get_all_probes()

    if filter_type:
        probes = [p for p in probes if p.get("attack_type") == filter_type]

    if dry_run:
        probes = [p for p in probes if p.get("attack_type") not in UNSAFE_ATTACK_TYPES]

    return probes
