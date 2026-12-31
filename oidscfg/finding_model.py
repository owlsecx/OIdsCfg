from __future__ import annotations

from typing import Dict, List

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

# Component key → display name
COMPONENTS: Dict[str, str] = {
    "suricata": "Suricata",
    "rules":    "Rule set",
    "snort":    "Snort 2/3",
    "zeek":     "Zeek",
    "wazuh":    "Wazuh / OSSEC",
}

def sev_rank(sev: str) -> int:
    """Lower is more severe (critical=0)."""
    try:
        return SEVERITIES.index(sev)
    except ValueError:
        return len(SEVERITIES)

def sev_at_least(sev: str, threshold: str) -> bool:
    return sev_rank(sev) <= sev_rank(threshold)

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))
