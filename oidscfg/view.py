from __future__ import annotations

from typing import Any, Callable, Dict, List

from .scoring import compute_score

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE, THE COMPARISON AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════


def _plain(f: Dict[str, Any]) -> Dict[str, Any]:
    return {"rule": f["rule"], "severity": f["severity"], "title": f["title"], "file": f["file"],
            "line": f["line"], "target": f["component"], "evidence": f["evidence"], "detail": f["detail"],
            "fix": f["fix"], "refs": " / ".join(f["attack"] + f["d3fend"])}


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(f) for f in rep["findings"] if f["severity"] != "pass"]


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The report with only the findings that `keep` wants, scored again."""
    want    = lambda found: [f for f in found if f["severity"] == "pass" or keep(_plain(f))]
    results = [dict(r, findings=want(r["findings"])) for r in rep["results"]]
    return dict(rep, findings=want(rep["findings"]), results=results, score=compute_score(results))


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    parts = rep["score"]["components"]
    return {"generated": rep["generated"], "root": rep["root"], "score": rep["score"]["score"],
            "grade": rep["score"]["grade"],
            "targets": [[r["component"], ", ".join(r["files"][:6]), parts[r["component"]]["grade"]]
                        for r in rep["results"]], "notes": []}
