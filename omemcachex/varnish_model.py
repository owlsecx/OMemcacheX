from __future__ import annotations

import re
from typing import Dict, List, Optional, Set, Tuple

from .helpers import expand_vars, parse_shell_vars, parse_unit, safe_split, version_tuple

_VD_ARG = set("abfhijlMnPprSsTtWIxE")
_VD_NOARG = set("CdFV?")

class VdModel:
    """Normalised varnishd command-line settings."""

    def __init__(self, source: str, kind: str) -> None:
        self.source = source
        self.kind = kind
        self.opts: Dict[str, List[str]] = {}
        self.opt_line: Dict[str, int] = {}
        self.params: Dict[str, str] = {}
        self.param_line: Dict[str, int] = {}
        self.readonly: Set[str] = set()
        self.unknown: List[Tuple[str, int]] = []
        self.unresolved: List[str] = []
        self.unit: Dict[str, List[Tuple[int, str]]] = {}
        self.version = ""
        self.has_flags = False

    def get(self, o: str) -> Optional[str]:
        v = self.opts.get(o)
        return v[-1] if v else None

    def all(self, o: str) -> List[str]:
        return self.opts.get(o, [])

    def has(self, o: str) -> bool:
        return o in self.opts

    def line(self, o: str) -> int:
        return self.opt_line.get(o, 0)

def parse_vd_tokens(model: VdModel, tokens: List[str], line: int = 0) -> None:
    i = 0
    if tokens and re.search(r"(^|/)varnishd$", tokens[0]):
        i = 1
    while i < len(tokens):
        t = tokens[i]
        i += 1
        if not t.startswith("-") or len(t) < 2:
            if t.startswith("$"):
                model.unresolved.append(t)
            continue
        model.has_flags = True
        o = t[1]
        if o in _VD_ARG:
            val = t[2:] if len(t) > 2 else (tokens[i] if i < len(tokens) else "")
            if len(t) == 2:
                i += 1
            if val.startswith("$"):
                model.unresolved.append(val)
            model.opts.setdefault(o, []).append(val)
            model.opt_line.setdefault(o, line)
            if o == "p" and "=" in val:
                k, v = val.split("=", 1)
                k = k.strip()
                if k == "feature" and k in model.params:
                    model.params[k] = model.params[k] + "," + v.strip()
                else:
                    model.params[k] = v.strip()
                model.param_line[k] = line
            elif o == "r":
                model.readonly |= {x.strip() for x in val.split(",") if x.strip()}
        elif o in _VD_NOARG:
            model.opts.setdefault(o, []).append("")
            model.opt_line.setdefault(o, line)
        else:
            model.unknown.append((t, line))

def parse_vd_default(text: str, src: str) -> VdModel:
    """Debian /etc/default/varnish (DAEMON_OPTS) or RHEL varnish.params."""
    m = VdModel(src, "vd_default")
    env, lines = parse_shell_vars(text)
    if any(k.startswith("VARNISH_") for k in env):
        m.kind = "vd_params"
        la, lp = env.get("VARNISH_LISTEN_ADDRESS", ""), env.get("VARNISH_LISTEN_PORT", "")
        if lp:
            parse_vd_tokens(m, ["-a", la + ":" + lp], lines.get("VARNISH_LISTEN_PORT", 0))
        aa = env.get("VARNISH_ADMIN_LISTEN_ADDRESS", "")
        ap = env.get("VARNISH_ADMIN_LISTEN_PORT", "")
        if ap or aa:
            parse_vd_tokens(m, ["-T", aa + ":" + (ap or "6082")],
                            lines.get("VARNISH_ADMIN_LISTEN_ADDRESS",
                                      lines.get("VARNISH_ADMIN_LISTEN_PORT", 0)))
        for var, flag in (("VARNISH_SECRET_FILE", "-S"), ("VARNISH_VCL_CONF", "-f"),
                          ("VARNISH_STORAGE", "-s")):
            if env.get(var):
                parse_vd_tokens(m, [flag, env[var]], lines.get(var, 0))
        if env.get("VARNISH_USER"):
            parse_vd_tokens(m, ["-j", "unix,user=" + env["VARNISH_USER"]],
                            lines.get("VARNISH_USER", 0))
    for var in ("DAEMON_OPTS", "VARNISHD_OPTS", "VARNISH_OPTS"):
        if env.get(var):
            parse_vd_tokens(m, safe_split(env[var]), lines.get(var, 0))
    return m

def parse_vd_unit(text: str, src: str) -> VdModel:
    m = VdModel(src, "vd_unit")
    unit = parse_unit(text)
    m.unit = unit
    env: Dict[str, str] = {}
    for _, v in unit.get("Environment", []):
        for tok in safe_split(v):
            if "=" in tok:
                k, val = tok.split("=", 1)
                env[k] = val
    for ln, v in unit.get("ExecStart", []):
        v = v.lstrip("@-:+!")
        if "varnishd" not in v:
            continue
        parse_vd_tokens(m, safe_split(expand_vars(v, env)), ln)
    return m

_VD_VERSION_RE = re.compile(r"varnish[-_ ]?(?:cache[-_ ]?)?(\d+\.\d+\.\d+)", re.I)

# (branch major.minor, fixed-in, label). Branches not listed and < 6.0 are EOL.
_VD_ISSUES: List[Tuple[Tuple[int, int, int], Tuple[int, int, int], str]] = [
    ((6, 0, 0), (6, 0, 11), "CVE-2022-45060 HTTP/2 request forgery"), ((7, 2, 0), (7, 2, 1), "CVE-2022-45060"),
    ((6, 0, 0), (6, 0, 12), "CVE-2023-44487 HTTP/2 rapid reset"), ((7, 3, 0), (7, 3, 1), "CVE-2023-44487"),
    ((7, 4, 0), (7, 4, 2), "CVE-2023-44487 HTTP/2 rapid reset"),
    ((6, 0, 0), (6, 0, 13), "CVE-2024-30156 HTTP/2 broke window"), ((7, 4, 0), (7, 4, 3), "CVE-2024-30156"),
    ((6, 0, 0), (6, 0, 14), "CVE-2025-47905 request smuggling"), ((7, 6, 0), (7, 6, 3), "CVE-2025-47905"),
    ((7, 7, 0), (7, 7, 1), "CVE-2025-47905 request smuggling"),
]

def vd_version_issues(ver: str) -> List[str]:
    vt = version_tuple(ver)
    hits: List[str] = []
    if vt < (6, 0, 0):
        hits.append("branch " + ver + " end-of-life")
    elif vt[:2] != (6, 0) and vt < (7, 6, 0):
        hits.append("branch " + str(vt[0]) + "." + str(vt[1]) + " end-of-life")
    for branch, fixed, lbl in _VD_ISSUES:
        if vt[:2] == branch[:2] and vt < fixed:
            hits.append(lbl)
    return hits

# ═══════════════════════════════════════════════════════════════
# VARNISH — varnishd CHECKS
# ═══════════════════════════════════════════════════════════════
