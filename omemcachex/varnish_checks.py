from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Set

from .context import Ctx, in_shared_dir, is_group_readable, is_world_readable, is_world_writable, mode_str
from .finding import finding
from .helpers import addr_class, mask_secret, parse_duration, parse_size, secret_weakness, unit_hardening_score
from .varnish_model import VdModel, vd_version_issues

def check_vd_admin(m: VdModel, f: str, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for t in m.all("T"):
        if not t or t.lower() == "none":
            continue
        c = addr_class(t)
        if c == "wildcard":
            out.append(finding("VNX-001", evidence="-T " + t, file=f, line=m.line("T")))
        elif c in ("public", "private", "name"):
            sev = "critical" if c == "public" else "high"
            out.append(finding("VNX-002", evidence="-T " + t + " (" + c + ")", file=f,
                               line=m.line("T"), severity=sev))
    sec = m.get("S")
    t_on = any(t and t.lower() != "none" for t in m.all("T"))
    if sec is not None and sec.lower() == "none":
        out.append(finding("VNX-003", evidence="-S none", file=f, line=m.line("S"),
                           severity="critical" if t_on else "high"))
    elif sec is None and t_on:
        out.append(finding("VNX-004", evidence="-T without -S", file=f, line=m.line("T")))
    elif sec:
        out += check_vd_secret(sec, f, m.line("S"), ctx)
    if m.has("M"):
        mm = m.get("M") or ""
        sev = "high" if addr_class(mm) not in ("loopback",) else "medium"
        out.append(finding("VNX-009", evidence="-M " + mm, file=f, line=m.line("M"), severity=sev))
    return out

def check_vd_secret(sec: str, f: str, line: int, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    p = ctx.real(sec)
    if not p.exists():
        out.append(finding("VNX-005", evidence="-S " + sec, file=f, line=line))
        return out
    sd = ctx.disp(p)
    if ctx.check_perms:
        if is_world_readable(p) or is_group_readable(p):
            sev = "high" if is_world_readable(p) else "medium"
            out.append(finding("VNX-006", evidence=sd + " mode " + mode_str(p), file=sd,
                               severity=sev))
    try:
        raw = p.read_bytes()[:4096]
    except OSError:
        return out
    printable = raw.decode("utf-8", errors="replace").strip()
    if len(raw) < 16 or (all(32 <= b < 127 or b in (9, 10, 13) for b in raw) and
                         secret_weakness(printable, 24)):
        why = "only " + str(len(raw)) + " bytes" if len(raw) < 16 else secret_weakness(printable, 24)
        out.append(finding("VNX-007", evidence=sd + ": " + mask_secret(printable, ctx.show_secrets) +
                           " — " + str(why), file=sd))
    return out

def _feature_set(v: str) -> Set[str]:
    return {x.strip().lower() for x in re.split(r"[,\s]+", v) if x.strip().startswith("+")}

def check_vd_daemon(m: VdModel, f: str, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    j = m.get("j")
    if j is not None:
        jl = j.lower()
        if jl.startswith("none"):
            out.append(finding("VNX-010", evidence="-j " + j, file=f, line=m.line("j")))
        elif jl.startswith("unix"):
            um = re.search(r"user=([^,\s]+)", j)
            if um and um.group(1) in ("root", "0"):
                out.append(finding("VNX-011", evidence="-j " + j, file=f, line=m.line("j")))
            elif not um:
                out.append(finding("VNX-012", evidence="-j " + j, file=f, line=m.line("j")))
    else:
        unit_user = [v for _, v in m.unit.get("User", [])]
        if unit_user and unit_user[-1] == "root" or not unit_user:
            out.append(finding("VNX-012", evidence="no -j (implicit jail)", file=f, severity="info"))
    if m.has("d"):
        out.append(finding("VNX-013", evidence="-d", file=f, line=m.line("d")))
    p = m.params
    pl = m.param_line
    if p.get("vcc_allow_inline_c", "off").lower() in ("on", "true", "1", "yes"):
        out.append(finding("VNX-014", evidence="-p vcc_allow_inline_c=" + p["vcc_allow_inline_c"],
                           file=f, line=pl.get("vcc_allow_inline_c", 0)))
    if p.get("vcc_unsafe_path", "off").lower() in ("on", "true", "1", "yes"):
        out.append(finding("VNX-015", evidence="-p vcc_unsafe_path=" + p["vcc_unsafe_path"],
                           file=f, line=pl.get("vcc_unsafe_path", 0)))
    feats = _feature_set(p.get("feature", ""))
    if "+esi_disable_xml_check" in feats:
        out.append(finding("VNX-016", evidence="feature=+esi_disable_xml_check", file=f,
                           line=pl.get("feature", 0)))
    relax = sorted(feats & {"+esi_ignore_https", "+esi_ignore_other_elements",
                            "+esi_remove_bom"})
    if relax:
        out.append(finding("VNX-017", evidence="feature=" + ",".join(relax), file=f,
                           line=pl.get("feature", 0)))
    for k in ("http_resp_hdr_len", "http_req_hdr_len"):
        b = parse_size(p.get(k, ""))
        if b is not None and b > 65536:
            out.append(finding("VNX-018", evidence=k + "=" + p[k], file=f, line=pl.get(k, 0)))
    for k, lim in (("http_req_size", 256 * 1024), ("http_resp_size", 1024 * 1024),
                   ("workspace_client", 1024 * 1024), ("workspace_backend", 1024 * 1024)):
        b = parse_size(p.get(k, ""))
        if b is not None and b > lim:
            out.append(finding("VNX-019", evidence=k + "=" + p[k], file=f, line=pl.get(k, 0)))
    dbg = p.get("debug", "")
    if any(x.strip().startswith("+") for x in dbg.split(",")):
        out.append(finding("VNX-020", evidence="debug=" + dbg, file=f, line=pl.get("debug", 0)))
    if "cc_command" in p:
        out.append(finding("VNX-021", evidence="cc_command=" + p["cc_command"][:80], file=f,
                           line=pl.get("cc_command", 0)))
    missing_ro = [k for k in ("cc_command", "vcc_allow_inline_c", "vcc_unsafe_path")
                  if k not in m.readonly]
    if missing_ro and m.kind != "vd_params":
        out.append(finding("VNX-022", evidence="-r missing: " + ",".join(missing_ro), file=f))
    if p.get("syslog_cli_traffic", "on").lower() in ("off", "false", "0", "no"):
        out.append(finding("VNX-023", evidence="syslog_cli_traffic=off", file=f,
                           line=pl.get("syslog_cli_traffic", 0)))
    for k, lim in (("timeout_idle", 60.0), ("send_timeout", 3600.0),
                   ("idle_send_timeout", 600.0), ("timeout_linger", 5.0)):
        d = parse_duration(p.get(k, ""))
        if d is not None and d > lim:
            out.append(finding("VNX-024", evidence=k + "=" + p[k], file=f, line=pl.get(k, 0)))
    for s in m.all("s"):
        parts = [x.strip() for x in s.split(",")]
        if "=" in parts[0]:
            parts = [parts[0].split("=", 1)[1]] + parts[1:]
        kind = parts[0].lower()
        if kind == "malloc" and (len(parts) < 2 or not parts[1]):
            out.append(finding("VNX-025", evidence="-s " + s, file=f, line=m.line("s")))
        elif kind == "file":
            if len(parts) < 3 or not parts[2]:
                out.append(finding("VNX-025", evidence="-s " + s, file=f, line=m.line("s"),
                                   severity="low"))
            if len(parts) >= 2 and parts[1] and in_shared_dir(parts[1], ctx):
                out.append(finding("VNX-026", evidence="-s " + s, file=f, line=m.line("s")))
    for a in m.all("a"):
        lower = a.lower()
        if "proxy" in lower.split(","):
            host = a.split(",")[0]
            if "=" in host:
                host = host.split("=", 1)[1]
            if addr_class(host) in ("wildcard", "public"):
                out.append(finding("VNX-027", evidence="-a " + a, file=f, line=m.line("a")))
    for vcl in m.all("f"):
        if vcl and in_shared_dir(vcl, ctx):
            out.append(finding("VNX-032", evidence="-f " + vcl, file=f, line=m.line("f")))
    for v in sorted(set(m.unresolved)):
        out.append(finding("VNX-033", evidence=v, file=f))
    if m.unit and unit_hardening_score(m.unit) == 0:
        out.append(finding("VNX-031", evidence="no ProtectSystem/PrivateTmp/NoNewPrivileges", file=f))
    if m.version:
        hits = vd_version_issues(m.version)
        if hits:
            out.append(finding("VER-002", evidence=m.version + ": " + "; ".join(hits), file=f))
        else:
            out.append(finding("VER-003", evidence="varnish " + m.version, file=f))
    return out

def audit_varnishd(m: VdModel, path: Path, ctx: Ctx) -> List[Dict[str, Any]]:
    f = ctx.disp(path)
    out: List[Dict[str, Any]] = []
    if ctx.check_perms and is_world_writable(path):
        out.append(finding("VNX-030", evidence=f + " mode " + mode_str(path), file=f))
    if not m.has_flags:
        out.append(finding("GEN-002", evidence=m.kind, file=f))
        return out
    out += check_vd_admin(m, f, ctx)
    out += check_vd_daemon(m, f, ctx)
    return out

def vd_summary(m: VdModel) -> Dict[str, Any]:
    return {
        "service": "varnishd", "source_kind": m.kind,
        "listen": " ".join(m.all("a")) or "<default :80>",
        "admin": " ".join(m.all("T")) or "<none/default>",
        "secret": m.get("S") or "<unset>", "jail": m.get("j") or "<default>",
        "vcl": " ".join(m.all("f")) or "<none>", "storage": " ".join(m.all("s")) or "<default>",
        "params": len(m.params), "version": m.version or "<unknown>",
    }

# ═══════════════════════════════════════════════════════════════
# VCL — LEXICAL HELPERS
# ═══════════════════════════════════════════════════════════════
