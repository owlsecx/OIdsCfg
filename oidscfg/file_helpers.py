from __future__ import annotations

from pathlib import Path
from typing import Any, Optional
import re
import time

# ═══════════════════════════════════════════════════════════════
# FILE HELPERS
# ═══════════════════════════════════════════════════════════════


def read_text(path: Path, limit: int = 32 * 1024 * 1024) -> Optional[str]:
    try:
        if not path.is_file():
            return None
        if path.stat().st_size > limit:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

def file_age_days(path: Path) -> Optional[float]:
    try:
        return (time.time() - path.stat().st_mtime) / 86400.0
    except OSError:
        return None

def parse_size(v: Any) -> Optional[int]:
    """Parse Suricata-style sizes: 1mb, 64 MiB, 4096, 1gb, 100kb."""
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return int(v)
    s = str(v).strip().lower().replace(" ", "")
    m = re.match(r"^(\d+(?:\.\d+)?)([kmgt]?)(i?b?)$", s)
    if not m:
        return None
    num = float(m.group(1))
    mult = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3, "t": 1024 ** 4}[m.group(2)]
    return int(num * mult)

def human_size(n: Optional[int]) -> str:
    if n is None:
        return "?"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n = n / 1024  # type: ignore[assignment]
    return str(n)

def truthy(v: Any) -> Optional[bool]:
    """YAML-ish boolean interpretation; None if not a boolean-like value."""
    if isinstance(v, bool):
        return v
    if v is None:
        return None
    s = str(v).strip().lower()
    if s in ("yes", "true", "on", "1", "y", "t"):
        return True
    if s in ("no", "false", "off", "0", "n", "f"):
        return False
    return None

def rel(path: Any, root: Optional[Path] = None) -> str:
    p = str(path)
    if root:
        try:
            return str(Path(p).resolve().relative_to(root.resolve()))
        except (ValueError, OSError):
            pass
    return p
