from __future__ import annotations

import ipaddress
import math
import re
import shlex
from typing import Dict, List, Optional, Set, Tuple

from .config_store import CONFIG

_COMMON_SECRETS: Set[str] = set("""
password passw0rd p@ssw0rd 123456 12345678 123456789 changeme secret admin root toor
memcache memcached varnish vcache letmein qwerty welcome default test test123 guest
password1 admin123 abc123 iloveyou monkey dragon master hunter2 trustno1 cache
""".split())

def mask_secret(s: str, show: bool = False) -> str:
    if show or CONFIG.get("show_secrets"):
        return s
    s = s.strip()
    if not s:
        return "<empty>"
    if len(s) <= 4:
        return "*" * len(s)
    return s[:2] + "*" * min(max(len(s) - 4, 4), 12) + s[-2:] + " (" + str(len(s)) + " chars)"

def shannon_bits(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values()) * n

def secret_weakness(s: str, min_len: Optional[int] = None) -> Optional[str]:
    """Return a human reason why the secret is weak, or None if it looks strong."""
    if min_len is None:
        min_len = int(CONFIG.get("min_secret_length", 32))
    t = s.strip()
    if not t:
        return "empty"
    if t.lower() in _COMMON_SECRETS:
        return "common / dictionary password"
    if re.fullmatch(r"(.)\1+", t):
        return "single repeated character"
    if len(t) < 12:
        return "only " + str(len(t)) + " characters"
    if len(set(t)) < 6:
        return "very low character variety"
    if shannon_bits(t) < 48:
        return "low entropy (~" + str(int(shannon_bits(t))) + " bits)"
    if len(t) < min_len and shannon_bits(t) < 96:
        return "shorter than " + str(min_len) + " characters"
    return None

# ═══════════════════════════════════════════════════════════════
# ADDRESS CLASSIFICATION
# ═══════════════════════════════════════════════════════════════

_WILDCARDS = {"0.0.0.0", "::", "*", "[::]", "", "inaddr_any", "any"}

def strip_port(addr: str) -> str:
    """'127.0.0.1:11211' / '[::1]:6082' / 'localhost' → host part."""
    a = addr.strip().strip("'\"")
    for pre in ("notls:", "tls:"):
        if a.lower().startswith(pre):
            a = a[len(pre):]
    if a.startswith("["):
        return a[1:a.index("]")] if "]" in a else a[1:]
    if a.count(":") == 1:
        return a.split(":", 1)[0]
    return a

_PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]

def addr_class(addr: str) -> str:
    """Classify an address: wildcard | loopback | private | public | name | unix."""
    a = strip_port(addr).lower()
    if a.startswith("/") or a.startswith("unix:") or a.startswith("@"):
        return "unix"
    if a in _WILDCARDS:
        return "wildcard"
    if a in ("localhost", "localhost.localdomain", "ip6-localhost"):
        return "loopback"
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return "name"
    if ip.is_unspecified:
        return "wildcard"
    if ip.is_loopback:
        return "loopback"
    if any(ip in n for n in _PRIVATE_NETS if n.version == ip.version) or ip.is_link_local:
        return "private"
    return "public"

def parse_size(v: str, unit_default: str = "") -> Optional[int]:
    """'64m' / '1g' / '1048576' / '512k' → bytes."""
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([kKmMgGtT]?)[bB]?\s*", v or "")
    if not m:
        return None
    n = float(m.group(1))
    u = (m.group(2) or unit_default).lower()
    mul = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3, "t": 1024 ** 4}[u]
    return int(n * mul)

def parse_duration(v: str) -> Optional[float]:
    """VCL / varnishd duration ('120s', '2h', '1y', '300') → seconds."""
    m = re.fullmatch(r"\s*(-?\d+(?:\.\d+)?)\s*(ms|s|m|h|d|w|y)?\s*", v or "")
    if not m:
        return None
    n = float(m.group(1))
    mul = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800,
           "y": 31536000, None: 1}[m.group(2)]
    return n * mul

def version_tuple(v: str) -> Tuple[int, int, int]:
    nums = [int(x) for x in re.findall(r"\d+", v or "")[:3]]
    while len(nums) < 3:
        nums.append(0)
    return nums[0], nums[1], nums[2]

# ═══════════════════════════════════════════════════════════════
# SHELL-STYLE INPUT PARSING  (sysconfig / default / params / units)
# ═══════════════════════════════════════════════════════════════

def join_continuations(text: str) -> List[Tuple[int, str]]:
    """Join backslash-continued lines; return (first_line_no, logical_line)."""
    out: List[Tuple[int, str]] = []
    buf = ""
    start = 0
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not buf:
            start = i
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        out.append((start, buf))
        buf = ""
    if buf:
        out.append((start, buf))
    return out

def safe_split(s: str) -> List[str]:
    try:
        return shlex.split(s, comments=False, posix=True)
    except ValueError:
        return s.replace('"', " ").replace("'", " ").split()

_ASSIGN_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")

def parse_shell_vars(text: str) -> Tuple[Dict[str, str], Dict[str, int]]:
    """Parse KEY=value assignments (quoted, continued). Returns (vars, line-numbers)."""
    env: Dict[str, str] = {}
    lines: Dict[str, int] = {}
    for ln, line in join_continuations(text):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = _ASSIGN_RE.match(s)
        if not m:
            continue
        k, v = m.group(1), m.group(2).strip()
        if v and v[0] in "\"'":
            q = v[0]
            end = v.find(q, 1)
            v = v[1:end] if end > 0 else v[1:]
        else:
            v = v.split("#", 1)[0].strip()
        env[k] = expand_vars(v, env)
        lines[k] = ln
    return env, lines

def expand_vars(s: str, env: Dict[str, str]) -> str:
    def rep(m: "re.Match[str]") -> str:
        name = m.group(1) or m.group(2)
        return env.get(name, m.group(0))
    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", rep, s)

def parse_unit(text: str) -> Dict[str, List[Tuple[int, str]]]:
    """Very small systemd unit parser: key → list of (line, value) across all sections."""
    out: Dict[str, List[Tuple[int, str]]] = {}
    for ln, line in join_continuations(text):
        s = line.strip()
        if not s or s[0] in "#;[":
            continue
        if "=" not in s:
            continue
        k, v = s.split("=", 1)
        out.setdefault(k.strip(), []).append((ln, v.strip()))
    return out

_UNIT_HARDENING = ("NoNewPrivileges", "ProtectSystem", "PrivateTmp", "ProtectHome",
                   "CapabilityBoundingSet", "PrivateDevices", "RestrictAddressFamilies",
                   "SystemCallFilter", "MemoryDenyWriteExecute")

def unit_hardening_score(unit: Dict[str, List[Tuple[int, str]]]) -> int:
    n = 0
    for k in _UNIT_HARDENING:
        vals = [v for _, v in unit.get(k, [])]
        if vals and vals[-1].lower() not in ("no", "false", "0", "off", ""):
            n += 1
    return n

# ═══════════════════════════════════════════════════════════════
# MEMCACHED — MODEL & PARSERS
# ═══════════════════════════════════════════════════════════════
