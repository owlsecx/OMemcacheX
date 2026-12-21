from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from .helpers import expand_vars, join_continuations, parse_shell_vars, parse_unit, safe_split

_MC_LONG: Dict[str, str] = {
    "port": "p", "udp-port": "U", "unix-socket": "s", "unix-mask": "a", "listen": "l", "daemon": "d",
    "enable-coredumps": "r", "memory-limit": "m", "conn-limit": "c", "user": "u", "lock-memory": "k",
    "verbose": "v", "pidfile": "P", "slab-growth-factor": "f", "slab-min-size": "n", "threads": "t",
    "enable-largepages": "L", "max-reqs-per-event": "R", "disable-cas": "C", "listen-backlog": "b",
    "protocol": "B", "max-item-size": "I", "enable-sasl": "S", "disable-flush-all": "F", "help": "h",
    "disable-dumping": "X", "disable-watch": "W", "auth-file": "Y", "memory-file": "e", "version": "V",
    "enable-ssl": "Z", "enable-shutdown": "A", "extended": "o", "license": "i", "return-error": "M",
    "napi-ids": "N", "delimiter": "D", "proxy-config": "proxy",
}
_MC_ARG = set("pUsalmcuPfnDtRbBIYeoN")
_MC_NOARG = set("drkMLCSFXWZAhVi")
_MC_SINGLE = set("pUsamcuPtRbBIYe")

class McModel:
    """Normalised memcached runtime settings, from any supported source."""

    def __init__(self, source: str, kind: str) -> None:
        self.source = source
        self.kind = kind
        self.flags: Dict[str, List[str]] = {}
        self.flag_line: Dict[str, int] = {}
        self.ext: Dict[str, str] = {}
        self.verbosity = 0
        self.unknown: List[Tuple[str, int]] = []
        self.dupes: List[Tuple[str, List[str]]] = []
        self.stats: Dict[str, str] = {}
        self.version = ""
        self.unit_user: Optional[str] = None
        self.unit: Dict[str, List[Tuple[int, str]]] = {}
        self.unresolved: List[str] = []
        self.has_flags = False

    # --- accessors --------------------------------------------------------
    def get(self, f: str) -> Optional[str]:
        v = self.flags.get(f)
        return v[-1] if v else None

    def has(self, f: str) -> bool:
        return f in self.flags

    def line(self, f: str) -> int:
        return self.flag_line.get(f, 0)

    def listen(self) -> Optional[List[str]]:
        if self.stats:
            inter = self.stats.get("inter", "NULL")
            return None if inter in ("NULL", "", "(null)") else re.split(r"[,\s]+", inter)
        if not self.has("l"):
            return None
        out: List[str] = []
        for v in self.flags["l"]:
            out += [x for x in re.split(r"[,\s]+", v) if x]
        return out

    def udp_port(self) -> Optional[int]:
        if self.stats and "udpport" in self.stats:
            return _int(self.stats["udpport"])
        v = self.get("U")
        return _int(v) if v is not None else None

    def tcp_port(self) -> int:
        if self.stats and "tcpport" in self.stats:
            return _int(self.stats["tcpport"]) or 11211
        return _int(self.get("p") or "11211") or 11211

    def sasl(self) -> bool:
        if self.stats:
            return self.stats.get("auth_enabled_sasl", "no") == "yes"
        return self.has("S")

    def ascii_auth(self) -> Optional[str]:
        if self.stats:
            return "(stats)" if self.stats.get("auth_enabled_ascii", "no") not in ("no", "0") else None
        return self.get("Y")

    def tls(self) -> bool:
        if self.stats:
            return self.stats.get("ssl_enabled", "no") == "yes"
        return self.has("Z")

    def user(self) -> Optional[str]:
        return self.get("u") or self.unit_user

def _int(v: Optional[str]) -> Optional[int]:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None

def parse_mc_tokens(model: McModel, tokens: List[str], line: int = 0) -> None:
    """Parse memcached command-line tokens into the model."""
    i = 0
    if tokens and re.search(r"(^|/)memcached$", tokens[0]):
        i = 1
    while i < len(tokens):
        t = tokens[i]
        i += 1
        if not t.startswith("-") or t == "-":
            if t.startswith("$"):
                model.unresolved.append(t)
            continue
        model.has_flags = True
        if t.startswith("--"):
            body = t[2:]
            val: Optional[str] = None
            if "=" in body:
                body, val = body.split("=", 1)
            f = _MC_LONG.get(body)
            if f is None:
                model.unknown.append((t, line))
                continue
            if f == "v":
                model.verbosity += 1
                continue
            if f in _MC_ARG or f == "proxy":
                if val is None and i < len(tokens):
                    val = tokens[i]
                    i += 1
                _mc_store(model, f, val or "", line)
            else:
                _mc_store(model, f, "", line)
            continue
        body = t[1:]
        if re.fullmatch(r"v+", body):
            model.verbosity += len(body)
            continue
        f = body[0]
        if f in _MC_ARG:
            val = body[1:] if len(body) > 1 else (tokens[i] if i < len(tokens) else "")
            if len(body) == 1:
                i += 1
            _mc_store(model, f, val, line)
        elif f in _MC_NOARG:
            for ch in body:
                if ch in _MC_NOARG:
                    _mc_store(model, ch, "", line)
                elif ch == "v":
                    model.verbosity += 1
                else:
                    model.unknown.append(("-" + ch, line))
        else:
            model.unknown.append((t, line))

def _mc_store(model: McModel, f: str, val: str, line: int) -> None:
    if f in _MC_SINGLE and f in model.flags and model.flags[f][-1] != val:
        model.dupes.append((f, model.flags[f] + [val]))
    model.flags.setdefault(f, []).append(val)
    model.flag_line.setdefault(f, line)
    if f == "o":
        for part in val.split(","):
            part = part.strip()
            if not part:
                continue
            if "=" in part:
                k, v = part.split("=", 1)
                model.ext[k.strip()] = v.strip()
            else:
                model.ext[part] = "1"

def parse_mc_conf(text: str, src: str) -> McModel:
    """Debian /etc/memcached.conf: one flag (and value) per line, '#' comments."""
    m = McModel(src, "mc_conf")
    for ln, line in join_continuations(text):
        s = line.split("#", 1)[0].strip() if not line.strip().startswith("#") else ""
        if s:
            parse_mc_tokens(m, safe_split(s), ln)
    return m

def parse_mc_sysconfig(text: str, src: str) -> McModel:
    """RHEL /etc/sysconfig/memcached: PORT, USER, MAXCONN, CACHESIZE, OPTIONS."""
    m = McModel(src, "mc_sysconfig")
    env, lines = parse_shell_vars(text)
    mapping = (("PORT", "-p"), ("USER", "-u"), ("MAXCONN", "-c"), ("CACHESIZE", "-m"))
    for var, flag in mapping:
        if env.get(var):
            parse_mc_tokens(m, [flag, env[var]], lines.get(var, 0))
    for var in ("OPTIONS", "MEMCACHED_OPTS", "DAEMON_ARGS"):
        if env.get(var):
            parse_mc_tokens(m, safe_split(env[var]), lines.get(var, 0))
    if not m.has_flags and env.get("ENABLE_MEMCACHED"):
        m.kind = "mc_default"
    return m

def parse_mc_unit(text: str, src: str) -> McModel:
    m = McModel(src, "mc_unit")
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
        if "memcached" not in v:
            continue
        parse_mc_tokens(m, safe_split(expand_vars(v, env)), ln)
    users = [v for _, v in unit.get("User", [])]
    if users:
        m.unit_user = users[-1]
    return m

def parse_mc_stats(text: str, src: str) -> McModel:
    """`echo 'stats settings' | nc` / `stats` exports: 'STAT key value' lines."""
    m = McModel(src, "mc_stats")
    for line in text.splitlines():
        p = line.strip().split(None, 2)
        if len(p) >= 2 and p[0] == "STAT":
            m.stats[p[1]] = p[2].strip() if len(p) > 2 else ""
    m.version = m.stats.get("version", "")
    m.has_flags = bool(m.stats)
    s = m.stats
    m.verbosity = _int(s.get("verbosity")) or 0
    if s.get("domain_socket") not in (None, "", "NULL"):
        m.flags["s"] = [s["domain_socket"]]
        if s.get("umask"):
            m.flags["a"] = [s["umask"]]
    for key, flag in (("maxconns", "c"), ("reqs_per_event", "R"), ("item_size_max", "I"),
                      ("num_threads", "t")):
        if key in s:
            m.flags[flag] = [s[key]]
    if "maxbytes" in s and _int(s["maxbytes"]) is not None:
        m.flags["m"] = [str((_int(s["maxbytes"]) or 0) // (1024 * 1024))]
    if s.get("shutdown_command") == "yes":
        m.flags["A"] = [""]
    if s.get("flush_enabled", "yes") == "no":
        m.flags["F"] = [""]
    if s.get("dump_enabled", "yes") == "no":
        m.flags["X"] = [""]
    if s.get("watch_enabled", "yes") == "no":
        m.flags["W"] = [""]
    if s.get("cas_enabled", "yes") == "no":
        m.flags["C"] = [""]
    if s.get("maxconns_fast", "yes") == "no":
        m.ext["no_maxconns_fast"] = "1"
    for k in ("ssl_chain_cert", "ssl_key", "ssl_min_version", "ssl_verify_mode", "ssl_ciphers",
              "idle_timeout", "ext_path", "memory_file"):
        if s.get(k) not in (None, "", "(null)", "NULL"):
            m.ext[k] = s[k]
    return m
