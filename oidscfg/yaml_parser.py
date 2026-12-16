from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# MINIMAL YAML PARSER (enough for suricata.yaml / update.yaml)
# ═══════════════════════════════════════════════════════════════


class YamlError(Exception):
    pass

def _yaml_strip_comment(line: str) -> str:
    out: List[str] = []
    q: Optional[str] = None
    prev = " "
    for ch in line:
        if q:
            out.append(ch)
            if ch == q:
                q = None
        else:
            if ch in ("'", '"') and (prev in " :[{,-" or not out):
                q = ch
                out.append(ch)
            elif ch == "#" and prev in " \t":
                break
            elif ch == "#" and not out:
                break
            else:
                out.append(ch)
        prev = ch
    return "".join(out).rstrip()

def _split_flow(s: str) -> List[str]:
    """Split a flow sequence/mapping body on top-level commas."""
    parts: List[str] = []
    depth = 0
    q: Optional[str] = None
    cur: List[str] = []
    for ch in s:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
            continue
        if ch in ("'", '"'):
            q = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur).strip())
    return parts

def yaml_scalar(s: str) -> Any:
    s = s.strip()
    if s == "" or s in ("~", "null", "Null", "NULL"):
        return None
    if s.startswith("[") and s.endswith("]"):
        return [yaml_scalar(x) for x in _split_flow(s[1:-1])]
    if s.startswith("{") and s.endswith("}"):
        d: Dict[str, Any] = {}
        for part in _split_flow(s[1:-1]):
            if ":" in part:
                k, v = part.split(":", 1)
                d[str(yaml_scalar(k))] = yaml_scalar(v)
        return d
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    low = s.lower()
    if low in ("yes", "true", "on"):
        return True
    if low in ("no", "false", "off"):
        return False
    if re.fullmatch(r"[-+]?\d+", s):
        try:
            return int(s)
        except ValueError:
            return s
    return s

_KEY_RE = re.compile(r"""^((?:"[^"]*")|(?:'[^']*')|[^:'"#][^:]*?)\s*:(?:\s+(.*)|)$""")

class MiniYaml:
    """Indentation-based YAML subset parser that also records line numbers per dotted path."""
    def __init__(self, text: str) -> None:
        self.toks: List[Tuple[int, str, int]] = []
        self.lines: Dict[str, int] = {}
        for n, raw in enumerate(text.splitlines(), 1):
            if raw.lstrip().startswith(("%YAML", "%TAG", "---", "...")) and not raw.startswith(" "):
                continue
            if "\t" in raw[: len(raw) - len(raw.lstrip())]:
                raw = raw.replace("\t", "    ")
            line = _yaml_strip_comment(raw)
            if not line.strip():
                continue
            ind = len(line) - len(line.lstrip(" "))
            self.toks.append((ind, line.strip(), n))
        self.i = 0
    def parse(self) -> Any:
        if not self.toks:
            return {}
        val = self._block(self.toks[0][0], "")
        return val
    def _block(self, indent: int, path: str) -> Any:
        if self.i >= len(self.toks):
            return None
        ind, text, _ = self.toks[self.i]
        if text.startswith("- ") or text == "-":
            return self._seq(ind, path)
        return self._map(ind, path)
    def _seq(self, indent: int, path: str) -> List[Any]:
        out: List[Any] = []
        idx = 0
        while self.i < len(self.toks):
            ind, text, ln = self.toks[self.i]
            if ind != indent or not (text.startswith("- ") or text == "-"):
                if ind > indent:
                    raise YamlError(f"line {ln}: unexpected indentation")
                break
            item = text[1:].strip()
            ipath = f"{path}[{idx}]"
            self.lines[ipath] = ln
            if item == "":
                self.i += 1
                if self.i < len(self.toks) and self.toks[self.i][0] > indent:
                    out.append(self._block(self.toks[self.i][0], ipath))
                else:
                    out.append(None)
            elif _KEY_RE.match(item) and not item.startswith(("[", "{", "'", '"')):
                # mapping inside sequence item: rewrite token at its virtual indent
                vind = indent + (len(text) - len(item))
                self.toks[self.i] = (vind, item, ln)
                out.append(self._map(vind, ipath))
            else:
                out.append(yaml_scalar(item))
                self.i += 1
            idx += 1
        return out
    def _map(self, indent: int, path: str) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        while self.i < len(self.toks):
            ind, text, ln = self.toks[self.i]
            if ind < indent:
                break
            if ind > indent:
                raise YamlError(f"line {ln}: unexpected indentation")
            if text.startswith("- ") or text == "-":
                break
            m = _KEY_RE.match(text)
            if not m:
                raise YamlError(f"line {ln}: cannot parse '{text[:40]}'")
            key = str(yaml_scalar(m.group(1)))
            rest = (m.group(2) or "").strip()
            kpath = f"{path}.{key}" if path else key
            self.lines[kpath] = ln
            self.i += 1
            if rest and rest not in ("|", ">", "|-", ">-"):
                if rest.startswith(("&", "*")):
                    rest = rest.split(None, 1)[1] if " " in rest else ""
                out[key] = yaml_scalar(rest)
                continue
            if rest in ("|", ">", "|-", ">-"):
                buf: List[str] = []
                while self.i < len(self.toks) and self.toks[self.i][0] > ind:
                    buf.append(self.toks[self.i][1])
                    self.i += 1
                out[key] = "\n".join(buf)
                continue
            if self.i < len(self.toks):
                nind, ntext, _ = self.toks[self.i]
                if nind > ind:
                    out[key] = self._block(nind, kpath)
                elif nind == ind and (ntext.startswith("- ") or ntext == "-"):
                    out[key] = self._seq(nind, kpath)
                else:
                    out[key] = None
            else:
                out[key] = None
        return out

def parse_yaml(text: str) -> Tuple[Any, Dict[str, int]]:
    y = MiniYaml(text)
    data = y.parse()
    return data, y.lines

def ydig(d: Any, path: str, default: Any = None) -> Any:
    """Fetch a dotted path from nested dicts; numeric parts index lists."""
    cur = d
    for part in path.split("."):
        if isinstance(cur, dict):
            if part in cur:
                cur = cur[part]
            else:
                return default
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return default
    return cur
