from __future__ import annotations

import re
from pathlib import Path

# ═══════════════════════════════════════════════════════════════
# IS IT A CONFIGURATION OF THIS PRODUCT AT ALL?
# ═══════════════════════════════════════════════════════════════

# One setting that only such a configuration has is enough. A file without any
# is not graded: no finding in it would look like a hardened system.
_KNOWN = re.compile(r"""^\s*%YAML | <ossec_config | <agent_config
 | ^\s*(?:vars|address-groups|outputs|af-packet|af-xdp|dpdk|netmap|pcap(?:-file)?|app-layer|default-rule-path|rule-files|stream|detect|default-log-dir|threading|runmode|host-mode|classification-file|reference-config-file|threshold-file|HOME_NET|eve-log|nfq|flow|defrag|max-pending-packets|enable-conf|disable-conf|modify-conf|drop-conf|sources|reload-command)\s*:
 | ^\s*(?:ipvar|portvar|var|config|preprocessor|output|dynamicpreprocessor|dynamicengine|dynamicdetection|event_filter|suppress|threshold|rate_filter)\s+\S
 | ^\s*include\s+(?:\$|\S+\.(?:rules|conf|config|lua)\b|['"(])
 | ^\s*(?:HOME_NET|EXTERNAL_NET|ips|stream\w*|binder|wizard|alert_\w+|normalizer|\w+_inspect|references|classifications|daq|detection|search_engine|snort)\s*=
 | ^[\s#]*(?:alert|drop|reject\w*|pass|log|activate|dynamic|sdrop|block|rewrite)\s+\S+\s+\S.*\(
 | ^\s*(?:@load|redef\s|\[(?:manager|worker|proxy|zeek|logger|bro)[\w-]*\]) """, re.I | re.M | re.X)
_LIMIT = 2_000_000


def why_unknown(path) -> str:
    """Reason why a file or directory cannot be graded, "" if it can."""
    path = Path(path)
    try:
        files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())[:2000]
    except OSError as e:
        return e.strerror or str(e)
    if not files:
        return "empty directory" if path.is_dir() else "not found"
    denied = ""
    for p in files:
        try:
            with open(p, "rb") as fh:
                text = fh.read(_LIMIT).decode("utf-8", "replace")
        except OSError as e:
            denied = e.strerror or str(e)
            continue
        if _KNOWN.search(text):
            return ""
    return denied or "no IDS setting in it"
