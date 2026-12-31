from __future__ import annotations

from .interactive_modules import module_compare
import sys
import time

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import module_about, module_catalog, module_coverage, module_demo, module_explain, module_export, module_full_scan, module_rules, module_score, module_settings, module_snort, module_suricata, module_wazuh, module_zeek
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [("1",  C.GREEN,   "Full Stack Audit",    "auto-discover everything under a root"),
    ("2",  C.CYAN,    "Suricata",            "suricata.yaml + rules + update.yaml"),
    ("3",  C.CYAN,    "Rule-Set Sanity",     "dup sids, disabled critical, pass rules"),
    ("4",  C.CYAN,    "Snort 2 / 3",         "snort.conf / snort.lua"),
    ("5",  C.CYAN,    "Zeek",                "local.zeek, node.cfg, networks.cfg"),
    ("6",  C.CYAN,    "Wazuh / OSSEC",       "ossec.conf HIDS posture"),
    ("7",  C.MAGENTA, "Coverage Matrix",     "which telemetry is on / off"),
    ("8",  C.MAGENTA, "Score & Grade",       "per component and overall"),
    ("9",  C.MAGENTA, "Export Last Report",  "TXT / MD / JSON / CSV / SARIF / HTML"),
    ("10", C.BLUE,    "Rule Catalog",        "all checks with severities"),
    ("11", C.BLUE,    "Explain Rule",        "detail, fix, ATT&CK, D3FEND"),
    ("12", C.BLUE,    "Self-test Demo",      "weak vs hardened lab"),
    ("C",  C.BLUE,    "Compare Reports",     "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",            "thresholds, severity, save dir ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"), ("X",  C.RED,     "Exit",                ""),]

_DISPATCH = {"1":  module_full_scan, "2":  module_suricata, "3":  module_rules, "4":  module_snort,
    "5":  module_zeek, "6":  module_wazuh, "7":  module_coverage, "8":  module_score, "9":  module_export,
    "10": module_catalog, "11": module_explain, "12": module_demo, "C":  module_compare, "S":  module_settings, "A":  module_about,}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print()
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
