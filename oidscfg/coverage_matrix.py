from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .finding_model import COMPONENTS

# ═══════════════════════════════════════════════════════════════
# COVERAGE MATRIX
# ═══════════════════════════════════════════════════════════════


ON, OFF, PART, NA = "ON", "OFF", "PARTIAL", "—"

def _rid_set(r: Dict[str, Any]) -> set:
    return {f["rule"] for f in r["findings"]}

def coverage_matrix(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    by: Dict[str, List[Dict[str, Any]]] = {}
    for r in results:
        by.setdefault(r["component"], []).append(r)
    rows: List[Tuple[str, Dict[str, str]]] = []
    def comp_state(comp: str, fn: Any) -> str:
        rs = by.get(comp)
        if not rs:
            return NA
        states = [fn(r, r.get("facts", {}), _rid_set(r)) for r in rs]
        if all(s == ON for s in states):
            return ON
        if all(s == OFF for s in states):
            return OFF
        if all(s == NA for s in states):
            return NA
        return PART
    def sur_proto(proto: str, evetype: str) -> Any:
        def f(r: Dict[str, Any], fa: Dict[str, Any], ids: set) -> str:
            if not fa.get("parsed"):
                return OFF
            if proto and proto in fa.get("app_disabled", []):
                return OFF
            if not fa.get("eve_enabled"):
                return OFF if not proto else PART
            if evetype and evetype not in fa.get("eve_types", []):
                return PART
            return ON
        return f
    def by_ids(off: str, part: str = "") -> Any:
        offs, parts = set(off.split()), set(part.split())
        return lambda r, fa, ids: OFF if ids & offs else (PART if ids & parts else ON)
    def zeek_on(exclude: str) -> Any:
        def f(r: Dict[str, Any], fa: Dict[str, Any], ids: set) -> str:
            if "ZEK-000" in ids or "ZEK-007" in ids:
                return OFF
            if "ZEK-011" in ids and exclude and any(exclude in (x.get("evidence") or "")
                                                   for x in r["findings"] if x["rule"] == "ZEK-011"):
                return OFF
            return ON
        return f
    def evasion_sur(r: Dict[str, Any], fa: Dict[str, Any], ids: set) -> str:
        bad = ids & {"SUR-030", "SUR-031", "SUR-032", "SUR-033", "SUR-055"}
        return ON if not bad else (OFF if len(bad) >= 3 else PART)
    def evasion_snort(r: Dict[str, Any], fa: Dict[str, Any], ids: set) -> str:
        bad = ids & {"SNR-010", "SNR-011", "SNR-020"}
        return ON if not bad else (OFF if {"SNR-010", "SNR-011"} <= bad else PART)
    def zeek_files(r: Dict[str, Any], fa: Dict[str, Any], ids: set) -> str:
        if "ZEK-000" in ids or "ZEK-007" in ids:
            return OFF
        return ON if fa.get("file_hashing") else PART
    def w(fn: Any) -> Any:
        return lambda r, fa, ids: OFF if not fa.get("parsed") else fn(r, fa, ids)
    rows.append(("Signature alerts", {
        "suricata": comp_state("suricata", by_ids("SUR-010 SUR-040 SUR-041 SUR-000", "SUR-001 SUR-011")), "snort": comp_state("snort", by_ids("SNR-040 SNR-030 SNR-000", "SNR-001 SNR-041")),
        "rules": comp_state("rules", by_ids("RUL-008", "RUL-006 RUL-005 RUL-001 RUL-007"))}))
    rows.append(("HTTP metadata", {"suricata": comp_state("suricata", sur_proto("http", "http")),
        "snort": comp_state("snort", by_ids("SNR-012")), "zeek": comp_state("zeek", zeek_on("http"))}))
    rows.append(("TLS / certificates", {
        "suricata": comp_state("suricata", sur_proto("tls", "tls")), "zeek": comp_state("zeek", by_ids("ZEK-000 ZEK-007", "ZEK-001"))}))
    rows.append(("DNS", {
        "suricata": comp_state("suricata", sur_proto("dns", "dns")), "zeek": comp_state("zeek", zeek_on("dns"))}))
    rows.append(("SMB / lateral movement", {
        "suricata": comp_state("suricata", sur_proto("smb", "smb")), "zeek": comp_state("zeek", zeek_on("smb"))}))
    rows.append(("File extraction / hashing", {
        "suricata": comp_state("suricata", sur_proto("", "files")), "zeek": comp_state("zeek", zeek_files)}))
    rows.append(("Flow / conn records", {
        "suricata": comp_state("suricata", sur_proto("", "flow")), "zeek": comp_state("zeek", zeek_on("conn"))}))
    rows.append(("Evasion resistance", {
        "suricata": comp_state("suricata", evasion_sur), "snort": comp_state("snort", evasion_snort),
        "zeek": comp_state("zeek", by_ids("ZEK-000", "ZEK-010"))}))
    rows.append(("Threat intel matching", {"zeek": comp_state("zeek", by_ids("ZEK-000 ZEK-003", "ZEK-004"))}))
    rows.append(("Inline prevention", {
        "suricata": comp_state("suricata", lambda r, fa, ids: ON if fa.get("inline") and "SUR-052" not in ids
                               else (PART if fa.get("inline") else OFF))}))
    rows.append(("Cross-tool correlation (community-id)", {
        "suricata": comp_state("suricata", lambda r, fa, ids: ON if fa.get("community_id") else OFF),
        "zeek": comp_state("zeek", lambda r, fa, ids: ON if fa.get("community_id") else OFF)}))
    rows.append(("Sensor health / drop stats", {"suricata": comp_state("suricata", by_ids("SUR-043"))}))
    rows.append(("File integrity monitoring", {"wazuh": comp_state("wazuh", w(by_ids("WAZ-001", "WAZ-002 WAZ-003")))}))
    rows.append(("Rootkit / anomaly checks", {"wazuh": comp_state("wazuh", w(by_ids("WAZ-010")))}))
    rows.append(("Vulnerability detection", {"wazuh": comp_state("wazuh", w(by_ids("WAZ-060", "WAZ-091")))}))
    rows.append(("Host log collection", {"wazuh": comp_state("wazuh", w(by_ids("WAZ-080", "WAZ-030 WAZ-070")))}))
    rows.append(("Active response", {
        "wazuh": comp_state("wazuh", w(lambda r, fa, ids: NA if not fa.get("active_response") else
                                       (PART if ids & {"WAZ-020", "WAZ-021"} else ON)))}))
    cols = [c for c in COMPONENTS if c in by]
    gaps = [name for name, cells in rows if cells and name != "Inline prevention" and all(v in (OFF, NA) for v in cells.values())
            and any(v == OFF for v in cells.values())]
    return {"columns": cols, "rows": [{"telemetry": n, "cells": c} for n, c in rows], "blind_spots": gaps}
