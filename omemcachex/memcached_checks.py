from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config_store import CONFIG
from .context import Ctx, in_shared_dir, is_group_readable, is_world_readable, is_world_writable, mode_str, read_text
from .finding import finding
from .helpers import addr_class, mask_secret, parse_size, secret_weakness, unit_hardening_score, version_tuple
from .memcached_model import McModel, _int

_MC_VERSION_RE = re.compile(r"\bmemcached[ /-]?v?(\d+\.\d+\.\d+)", re.I)

# Known-issue table: (fixed_in, label)
_MC_ISSUES: List[Tuple[Tuple[int, int, int], str]] = [
    ((1, 4, 33), "CVE-2016-8704/8705/8706 remote code execution"),
    ((1, 4, 39), "CVE-2017-9951 heap over-read"),
    ((1, 5, 6), "CVE-2018-1000115 UDP enabled by default (amplification)"),
    ((1, 5, 22), "CVE-2019-15026 stack over-read (unix socket)"),
    ((1, 6, 9), "CVE-2021-37519 authfile buffer overflow"),
    ((1, 6, 22), "CVE-2023-46852/46853 proxy-mode out-of-bounds"),
]

# ═══════════════════════════════════════════════════════════════
# MEMCACHED — CHECKS
# ═══════════════════════════════════════════════════════════════

def mc_exposure(m: McModel) -> str:
    """none (unix only) | loopback | private | public | wildcard."""
    lst = m.listen()
    if lst is None:
        if m.has("s") and not m.stats:
            # memcached disables the TCP/UDP listeners when -s is set
            return "none"
        return "wildcard"
    classes = [addr_class(a) for a in lst]
    for c in ("wildcard", "public", "name", "private"):
        if c in classes:
            return "public" if c == "name" else c
    return "loopback"

def check_mc_network(m: McModel, f: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    lst = m.listen()
    expo = mc_exposure(m)
    if lst is None and expo == "wildcard":
        ev = "inter NULL" if m.stats else "no -l flag"
        out.append(finding("MCX-001", evidence=ev, file=f))
    elif lst:
        for a in lst:
            c = addr_class(a)
            if c == "wildcard":
                out.append(finding("MCX-002", evidence="-l " + a, file=f, line=m.line("l")))
            elif c == "public":
                out.append(finding("MCX-003", evidence="-l " + a, file=f, line=m.line("l")))
    udp = m.udp_port()
    old = bool(m.version) and version_tuple(m.version) < (1, 5, 6)
    if udp is not None and udp != 0:
        out.append(finding("MCX-004", evidence="-U " + str(udp), file=f, line=m.line("U")))
    elif udp is None and old:
        out.append(finding("MCX-004", evidence="version " + m.version + " without -U 0 (UDP 11211 on)",
                           file=f))
    elif udp is None and not m.stats:
        out.append(finding("MCX-005", evidence="no -U flag", file=f))
    mask = m.get("a")
    mv = _int_oct(mask) if mask else None
    if mask and mv is not None and mv & 0o006:
        out.append(finding("MCX-060", evidence="-a " + mask, file=f, line=m.line("a")))
    sock = m.get("s") or ""
    if sock and in_shared_dir(sock):
        out.append(finding("MCX-061", evidence="-s " + sock, file=f, line=m.line("s")))
    pid = m.get("P")
    if pid and in_shared_dir(pid):
        out.append(finding("MCX-061", evidence="-P " + pid, file=f, line=m.line("P")))
    return out

def _int_oct(v: str) -> Optional[int]:
    try:
        return int(v.strip(), 8)
    except (ValueError, AttributeError):
        return None

def check_mc_auth(m: McModel, f: str, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    expo = mc_exposure(m)
    auth = m.sasl() or bool(m.ascii_auth())
    if not auth:
        if expo in ("wildcard", "public", "private"):
            out.append(finding("MCX-010", evidence="no -S / -Y on " + expo + " listener", file=f))
        else:
            out.append(finding("MCX-011", evidence="no -S / -Y", file=f))
    af = m.get("Y")
    if af:
        p = ctx.real(af)
        if not p.exists():
            out.append(finding("MCX-014", evidence="-Y " + af + " (not found)", file=f,
                               line=m.line("Y")))
        else:
            if ctx.check_perms and (is_world_readable(p) or is_group_readable(p)):
                out.append(finding("MCX-012", evidence=af + " mode " + mode_str(p), file=f,
                                   line=m.line("Y")))
            out += check_mc_authfile(p, ctx)
    if m.sasl():
        out += check_sasl_files(m, f, ctx)
    return out

def check_mc_authfile(p: Path, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    text = read_text(p) or ""
    for ln, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#") or ":" not in s:
            continue
        user, pw = s.split(":", 1)
        why = secret_weakness(pw, 16)
        if why:
            out.append(finding("MCX-013", evidence=user + ":" + mask_secret(pw, ctx.show_secrets) +
                               " — " + why, file=ctx.disp(p), line=ln))
    return out

_SASL_CONF_PATHS = ("/etc/sasl2/memcached.conf", "/usr/lib/sasl2/memcached.conf",
                    "/usr/lib64/sasl2/memcached.conf", "/etc/sasl/memcached.conf")

def check_sasl_files(m: McModel, f: str, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    found = None
    for cand in _SASL_CONF_PATHS:
        p = ctx.real(cand)
        if p.exists():
            found = p
            break
    if found is None:
        out.append(finding("MCX-014", evidence="-S set but no sasl2/memcached.conf found", file=f,
                           severity="low"))
        return out
    if ctx.check_perms and (is_world_writable(found) or is_world_readable(found)):
        out.append(finding("MCX-015", evidence=ctx.disp(found) + " mode " + mode_str(found),
                           file=ctx.disp(found)))
    elif ctx.check_perms and is_world_writable(found.parent):
        out.append(finding("MCX-015", evidence=ctx.disp(found.parent) + " is world-writable",
                           file=ctx.disp(found)))
    text = read_text(found) or ""
    kv: Dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line and not line.strip().startswith("#"):
            k, v = line.split(":", 1)
            kv[k.strip().lower()] = v.strip()
    mechs = kv.get("mech_list", "").upper().split()
    if ("PLAIN" in mechs or not mechs) and not m.tls():
        out.append(finding("MCX-017", evidence="mech_list: " + (kv.get("mech_list") or "<default>"),
                           file=ctx.disp(found)))
    db = kv.get("sasldb_path", "/etc/sasldb2")
    dbp = ctx.real(db)
    if dbp.exists() and ctx.check_perms and is_world_readable(dbp):
        out.append(finding("MCX-016", evidence=db + " mode " + mode_str(dbp), file=ctx.disp(dbp)))
    return out

_WEAK_CIPHERS_RE = re.compile(r"(^|[:+\s,])(NULL|EXPORT|EXP-|RC4|DES-CBC|3DES|MD5|aNULL|eNULL)", re.I)

def check_mc_tls(m: McModel, f: str, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    expo = mc_exposure(m)
    if not m.tls():
        if expo in ("wildcard", "public", "private"):
            out.append(finding("MCX-020", evidence="no -Z on " + expo + " listener", file=f))
        return out
    chain, key = m.ext.get("ssl_chain_cert"), m.ext.get("ssl_key")
    if not chain or not key:
        miss = [n for n, v in (("ssl_chain_cert", chain), ("ssl_key", key)) if not v]
        out.append(finding("MCX-021", evidence="missing " + ", ".join(miss), file=f,
                           line=m.line("Z")))
    mv = (m.ext.get("ssl_min_version") or "").lower().replace(".", "")
    if mv in ("tlsv1", "tlsv10", "tlsv11", "tls1", "tls10", "tls11", "0", "1", "2"):
        out.append(finding("MCX-022", evidence="ssl_min_version=" + m.ext["ssl_min_version"],
                           file=f, line=m.line("o")))
    vm = m.ext.get("ssl_verify_mode", "0")
    if vm in ("0", "none", ""):
        out.append(finding("MCX-023", evidence="ssl_verify_mode=" + (vm or "0"), file=f))
    if key and ctx.check_perms:
        kp = ctx.real(key)
        if kp.exists() and (is_world_readable(kp) or is_group_readable(kp)):
            out.append(finding("MCX-024", evidence=key + " mode " + mode_str(kp), file=f))
    ciph = m.ext.get("ssl_ciphers", "")
    if ciph and _WEAK_CIPHERS_RE.search(ciph):
        out.append(finding("MCX-025", evidence="ssl_ciphers=" + ciph, file=f))
    return out

def check_mc_privilege(m: McModel, f: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    u = m.user()
    if u and u.strip() in ("root", "0"):
        src = "-u root" if m.get("u") else "User=root"
        out.append(finding("MCX-030", evidence=src, file=f, line=m.line("u")))
    elif not u and not m.stats and m.kind != "mc_stats":
        out.append(finding("MCX-031", evidence="no -u / User=", file=f))
    if m.has("r"):
        out.append(finding("MCX-032", evidence="-r", file=f, line=m.line("r")))
    if m.has("k"):
        out.append(finding("MCX-033", evidence="-k", file=f, line=m.line("k")))
    if m.has("L"):
        out.append(finding("MCX-034", evidence="-L", file=f, line=m.line("L")))
    return out

def check_mc_resources(m: McModel, f: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    c = _int(m.get("c"))
    if c is not None and c > int(CONFIG.get("max_conns_warn", 65536)):
        out.append(finding("MCX-040", evidence="-c " + str(c), file=f, line=m.line("c")))
    mem = m.get("m")
    if mem is not None:
        mb = parse_size(mem)
        if mb is not None:
            if mb == 0:
                out.append(finding("MCX-041", evidence="-m 0 (unbounded)", file=f, line=m.line("m")))
            elif mb >= 256 * 1024:
                out.append(finding("MCX-041", evidence="-m " + mem + " MB", file=f,
                                   line=m.line("m"), severity="low"))
    r = _int(m.get("R"))
    if r is not None and r > int(CONFIG.get("max_reqs_warn", 200)):
        out.append(finding("MCX-042", evidence="-R " + str(r), file=f, line=m.line("R")))
    item = m.get("I")
    if item:
        b = parse_size(item)
        if b is not None and b > 8 * 1024 * 1024:
            out.append(finding("MCX-043", evidence="-I " + item, file=f, line=m.line("I")))
    if "no_maxconns_fast" in m.ext:
        out.append(finding("MCX-044", evidence="-o no_maxconns_fast", file=f, line=m.line("o")))
    if "idle_timeout" not in m.ext or m.ext.get("idle_timeout") in ("0", ""):
        if mc_exposure(m) != "none":
            out.append(finding("MCX-045", evidence="idle_timeout unset/0", file=f))
    if m.version and (1, 5, 0) <= version_tuple(m.version) < (1, 6, 0) and "modern" not in m.ext:
        out.append(finding("MCX-047", evidence="1.5.x without -o modern", file=f))
    for key in ("ext_path",):
        v = m.ext.get(key)
        if v and in_shared_dir(v.split(":", 1)[0]):
            out.append(finding("MCX-064", evidence=key + "=" + v, file=f, line=m.line("o")))
    mf = m.get("e") or m.ext.get("memory_file")
    if mf and in_shared_dir(mf):
        out.append(finding("MCX-064", evidence="memory_file " + mf, file=f, line=m.line("e")))
    return out

def check_mc_commands(m: McModel, f: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    expo = mc_exposure(m)
    exposed = expo in ("wildcard", "public", "private")
    noauth = not (m.sasl() or m.ascii_auth())
    if m.has("A"):
        sev = "high" if noauth or exposed else "medium"
        out.append(finding("MCX-050", evidence="-A / shutdown_command yes", file=f,
                           line=m.line("A"), severity=sev))
    if not m.has("F"):
        out.append(finding("MCX-051", evidence="flush_all allowed", file=f,
                           severity="medium" if exposed else "low"))
    if not m.has("X"):
        out.append(finding("MCX-052", evidence="lru_crawler metadump allowed", file=f,
                           severity="medium" if exposed else "low"))
    if not m.has("W"):
        out.append(finding("MCX-053", evidence="watch allowed", file=f,
                           severity="low" if exposed else "info"))
    if m.verbosity >= 2:
        out.append(finding("MCX-054", evidence="-" + "v" * m.verbosity, file=f))
    return out

def check_mc_hygiene(m: McModel, f: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for tok, ln in m.unknown:
        out.append(finding("MCX-066", evidence=tok, file=f, line=ln))
    for fl, vals in m.dupes:
        out.append(finding("MCX-067", evidence="-" + fl + " " + " / ".join(vals), file=f,
                           line=m.line(fl)))
    for v in sorted(set(m.unresolved)):
        out.append(finding("MCX-065", evidence=v, file=f))
    if m.unit and unit_hardening_score(m.unit) == 0:
        out.append(finding("MCX-063", evidence="no NoNewPrivileges/ProtectSystem/PrivateTmp", file=f))
    return out

def check_mc_version(m: McModel, f: str) -> List[Dict[str, Any]]:
    if not m.version:
        return []
    vt = version_tuple(m.version)
    hits = [lbl for fixed, lbl in _MC_ISSUES if vt < fixed]
    if hits:
        return [finding("VER-001", evidence=m.version + ": " + "; ".join(hits), file=f)]
    return [finding("VER-003", evidence="memcached " + m.version, file=f)]

def audit_memcached(m: McModel, path: Path, ctx: Ctx) -> List[Dict[str, Any]]:
    f = ctx.disp(path)
    out: List[Dict[str, Any]] = []
    if ctx.check_perms and is_world_writable(path):
        out.append(finding("MCX-062", evidence=f + " mode " + mode_str(path), file=f))
    if not m.has_flags:
        out.append(finding("GEN-002", evidence=m.kind, file=f))
        return out
    out += check_mc_network(m, f)
    out += check_mc_auth(m, f, ctx)
    out += check_mc_tls(m, f, ctx)
    out += check_mc_privilege(m, f)
    out += check_mc_resources(m, f)
    out += check_mc_commands(m, f)
    out += check_mc_hygiene(m, f)
    out += check_mc_version(m, f)
    return out

def mc_summary(m: McModel) -> Dict[str, Any]:
    lst = m.listen()
    return {
        "service": "memcached", "source_kind": m.kind,
        "listen": ",".join(lst) if lst else "<all interfaces>",
        "exposure": mc_exposure(m), "tcp_port": m.tcp_port(),
        "udp_port": m.udp_port() if m.udp_port() is not None else "<default>",
        "user": m.user() or "<unset>", "sasl": m.sasl(), "authfile": bool(m.ascii_auth()),
        "tls": m.tls(), "memory_mb": m.get("m") or "<default 64>",
        "maxconns": m.get("c") or "<default 1024>", "version": m.version or "<unknown>",
    }

# ═══════════════════════════════════════════════════════════════
# VARNISH — varnishd MODEL & PARSERS
# ═══════════════════════════════════════════════════════════════
