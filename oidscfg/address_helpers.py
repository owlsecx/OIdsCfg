from __future__ import annotations

from typing import Any, List
import ipaddress

from .yaml_parser import _split_flow

# ═══════════════════════════════════════════════════════════════
# ADDRESS / VARIABLE HELPERS
# ═══════════════════════════════════════════════════════════════


def split_addr_group(v: Any) -> List[str]:
    if v is None:
        return []
    if isinstance(v, list):
        items = [str(x) for x in v]
    else:
        s = str(v).strip().strip('"').strip("'")
        if s.startswith("[") and s.endswith("]"):
            s = s[1:-1]
        items = [x.strip() for x in _split_flow(s)]
    out: List[str] = []
    for it in items:
        it = it.strip().strip('"').strip("'")
        if it.startswith("[") and it.endswith("]"):
            out.extend(split_addr_group(it))
        elif it:
            out.append(it)
    return out

def addr_is_any(v: Any) -> bool:
    items = split_addr_group(v)
    return any(x.lower() == "any" or x in ("0.0.0.0/0", "::/0") for x in items) and \
        not any(x.startswith("!") for x in items)

def broad_prefixes(v: Any) -> List[str]:
    """Return entries that are overly broad (< /8 for v4, < /16 for v6) or public ranges."""
    bad: List[str] = []
    for it in split_addr_group(v):
        if it.startswith(("!", "$")):
            continue
        try:
            net = ipaddress.ip_network(it, strict=False)
        except ValueError:
            continue
        if net.version == 4 and net.prefixlen < 8:
            bad.append(it)
        elif net.version == 6 and net.prefixlen < 16:
            bad.append(it)
        elif net.version == 4 and net.prefixlen <= 16 and net.is_global:
            bad.append(it)
    return bad
