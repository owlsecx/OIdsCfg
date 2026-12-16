from __future__ import annotations

from typing import Optional
import textwrap

from .finding_model import COMPONENTS
from .rule_catalog import ATTACK_NAMES, D3FEND_NAMES, RULES

# ═══════════════════════════════════════════════════════════════
# RULE CATALOG VIEWS
# ═══════════════════════════════════════════════════════════════


def list_rules_text(component: str = "") -> str:
    o = [f"{'ID':<9} {'SEV':<9} {'COMPONENT':<10} TITLE"]
    for rid, r in RULES.items():
        if component and r["component"] != component:
            continue
        o.append(f"{rid:<9} {r['severity']:<9} {r['component']:<10} {r['title']}")
    o.append(f"\n{len(RULES)} rules")
    return "\n".join(o) + "\n"

def explain_rule(rid: str) -> Optional[str]:
    r = RULES.get(rid.upper().strip())
    if not r:
        return None
    o = [f"{r['id']} — {r['title']}", f"Component : {COMPONENTS.get(r['component'], r['component'])}",
         f"Severity  : {r['severity']}", f"Telemetry : {r['telemetry']}", ""]
    o.extend(textwrap.wrap(r["detail"], 76))
    o.append("")
    o.append("Remediation:")
    o.extend("  " + ln for ln in textwrap.wrap(r["fix"], 74))
    if r["attack"]:
        o.append("")
        o.append("MITRE ATT&CK:")
        o.extend(f"  {t:<10} {ATTACK_NAMES.get(t, '')}" for t in r["attack"])
    if r["d3fend"]:
        o.append("")
        o.append("MITRE D3FEND:")
        o.extend(f"  {d:<10} {D3FEND_NAMES.get(d, '')}" for d in r["d3fend"])
    return "\n".join(o) + "\n"
