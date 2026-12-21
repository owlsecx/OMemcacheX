from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .context import Ctx, is_world_writable, mode_str
from .finding import finding
from .helpers import addr_class, mask_secret, parse_duration, version_tuple
from .vcl_model import Vcl, line_of

_SPOOFABLE_SUBJECT_RE = re.compile(
    r"req\.http\.(x-forwarded-for|x-real-ip|true-client-ip|cf-connecting-ip|x-client-ip|"
    r"forwarded|x-cluster-client-ip|fastly-client-ip)", re.I)

# ═══════════════════════════════════════════════════════════════
# VCL — CHECKS
# ═══════════════════════════════════════════════════════════════

def _acl_entry_class(ent: str) -> Tuple[str, int]:
    host, _, bits = ent.partition("/")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return ("name" if host else "empty"), 0
    plen = int(bits) if bits.isdigit() else (32 if ip.version == 4 else 128)
    if plen == 0:
        return "any", 0
    try:
        net = ipaddress.ip_network(host + "/" + str(plen), strict=False)
    except ValueError:
        return "bad", plen
    if net.is_loopback:
        return "loopback", plen
    if net.is_private:
        return "private", plen
    return "public", plen

def check_vcl_access(v: Vcl, f: str, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for name, ents in v.acls.items():
        for ent, neg, ln in ents:
            if neg:
                continue
            cls, plen = _acl_entry_class(ent)
            if cls == "any":
                out.append(finding("VCL-001", evidence="acl " + name + ' { "' + ent + '" }', file=f,
                                   line=ln))
            elif cls == "public":
                big = (plen <= 16 and ":" not in ent) or (":" in ent and plen <= 48)
                out.append(finding("VCL-002", evidence="acl " + name + " " + ent, file=f, line=ln,
                                   severity="medium" if big else "low"))
            elif cls == "private" and ((plen <= 8 and ":" not in ent) or (":" in ent and plen <= 16)):
                out.append(finding("VCL-002", evidence="acl " + name + " " + ent + " (very broad)",
                                   file=f, line=ln, severity="low"))
            elif cls == "name" and ent not in ("localhost",):
                out.append(finding("VCL-008", evidence="acl " + name + ' "' + ent + '"', file=f,
                                   line=ln))
    # all ACL references that use a spoofable subject
    for subj, acl in v.acl_refs(v.text):
        if _SPOOFABLE_SUBJECT_RE.search(subj):
            pos = v.text.find(subj)
            out.append(finding("VCL-005", evidence=subj + " ~ " + acl, file=f,
                               line=line_of(v.text, pos)))
    # PURGE / BAN reachability
    targets = [(m.start(), "purge", m.group(0)) for m in
               re.finditer(r"return\s*\(\s*purge\s*\)|\bpurge\s*;", v.masked)]
    targets += [(m.start(), "ban", m.group(0)) for m in
                re.finditer(r"\b(?:std\.)?ban\s*\(", v.masked)]
    targets += [(m.start(), "purge", m.group(0)) for m in
                re.finditer(r"\bpurge\.(?:hard|soft)\s*\(|\bxkey\.(?:purge|softpurge)\s*\(", v.masked)]
    for pos, kind, tok in targets:
        if v.sub_at(pos) is None:
            continue
        g = v.guard_text(pos)
        refs = v.acl_refs(g)
        good_refs = [r for r in refs if not _SPOOFABLE_SUBJECT_RE.search(r[0])]
        token_gate = re.search(r"req\.http\.[\w-]+\s*(==|!=)\s*\"[^\"]{12,}\"", g)
        if good_refs or token_gate:
            if token_gate and not good_refs:
                hv = re.search(r"\"([^\"]+)\"", token_gate.group(0))
                if hv:
                    out.append(finding("VCL-009", evidence="purge token " +
                                       mask_secret(hv.group(1), ctx.show_secrets),
                                       file=f, line=line_of(v.text, pos), severity="medium",
                                       title="Hard-coded purge/ban token in VCL"))
            continue
        rid = "VCL-003" if kind == "purge" else "VCL-004"
        sev = None
        if refs:
            sev = "high"
        out.append(finding(rid, evidence=tok.strip() + (" (only spoofable ACL)" if refs else ""),
                           file=f, line=line_of(v.text, pos), severity=sev))
    for m in re.finditer(r"\b(?:std\.)?ban\s*\(([^;]*)\)\s*;", v.text):
        args = m.group(1)
        hdrs = [h for h in re.findall(r"req\.http\.([\w-]+)", args) if h.lower() != "host"]
        if hdrs:
            out.append(finding("VCL-006", evidence="ban(... req.http." + hdrs[0] + " ...)", file=f,
                               line=line_of(v.text, m.start())))
    for m in re.finditer(r"set\s+req\.(hash_always_miss|hash_ignore_busy)\s*=\s*true", v.masked):
        g = v.guard_text(m.start())
        if not [r for r in v.acl_refs(g) if not _SPOOFABLE_SUBJECT_RE.search(r[0])]:
            out.append(finding("VCL-007", evidence="req." + m.group(1) + " = true", file=f,
                               line=line_of(v.text, m.start()),
                               severity="medium" if "req.http." in g else "low"))
    for m in re.finditer(r"req\.http\.Authorization\s*(==|!=|~)\s*\"(Basic\s+([A-Za-z0-9+/=]{6,}))\"",
                         v.text, re.I):
        import base64
        user = "?"
        try:
            user = base64.b64decode(m.group(3) + "==").decode("utf-8", "replace").split(":", 1)[0]
        except (ValueError, UnicodeDecodeError):
            pass
        out.append(finding("VCL-009", evidence="Basic " + mask_secret(m.group(3), ctx.show_secrets) +
                           " (user '" + user + "')", file=f, line=line_of(v.text, m.start())))
    return out

def _unconditional(v: Vcl, pattern: str, sub: str, flags: int = re.I) -> List[int]:
    out: List[int] = []
    for s in v.sub(sub):
        for m in re.finditer(pattern, v.masked[s.body_start:s.end], flags):
            pos = s.body_start + m.start()
            if not v.is_conditional(pos):
                out.append(pos)
    return out

def _anywhere(v: Vcl, pattern: str, sub: str, flags: int = re.I) -> List[int]:
    out: List[int] = []
    for s in v.sub(sub):
        for m in re.finditer(pattern, v.masked[s.body_start:s.end], flags):
            out.append(s.body_start + m.start())
    return out

def check_vcl_cache(v: Vcl, f: str, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    recv = v.sub_text("vcl_recv")
    for pos in _unconditional(v, r"return\s*\(\s*(hash|lookup)\s*\)", "vcl_recv"):
        if not re.search(r"authorization", recv, re.I):
            out.append(finding("VCL-010", evidence="return (hash) without Authorization handling",
                               file=f, line=line_of(v.text, pos)))
        break
    for pos in _anywhere(v, r"unset\s+req\.http\.Authorization\b", "vcl_recv"):
        out.append(finding("VCL-011", evidence="unset req.http.Authorization", file=f,
                           line=line_of(v.text, pos)))
    for pos in _unconditional(v, r"unset\s+req\.http\.Cookie\s*;", "vcl_recv"):
        out.append(finding("VCL-014", evidence="unset req.http.Cookie (unconditional)", file=f,
                           line=line_of(v.text, pos)))
    for pos in _anywhere(v, r"return\s*\(\s*(hash|lookup)\s*\)", "vcl_recv"):
        hdr = " ".join(h for h, _ in v.chain(pos))
        if re.search(r"req\.(method|request)\s*(==|~)\s*\"[^\"]*(POST|PUT|DELETE|PATCH)", hdr, re.I):
            out.append(finding("VCL-016", evidence=hdr[:90], file=f, line=line_of(v.text, pos)))
    bresp_names = ("vcl_backend_response", "vcl_fetch")
    for bn in bresp_names:
        btxt = v.sub_text(bn)
        if not btxt:
            continue
        handles_cookie = re.search(r"set-cookie", btxt, re.I) is not None
        delivers = _unconditional(v, r"return\s*\(\s*deliver\s*\)", bn)
        if delivers and not handles_cookie:
            out.append(finding("VCL-012", evidence="unconditional return (deliver) in " + bn +
                               ", Set-Cookie not handled", file=f, line=line_of(v.text, delivers[0])))
        for pos in _unconditional(v, r"unset\s+beresp\.http\.Set-Cookie\s*;", bn):
            out.append(finding("VCL-013", evidence="unset beresp.http.Set-Cookie (unconditional)",
                               file=f, line=line_of(v.text, pos)))
        ttls = _unconditional(v, r"set\s+beresp\.ttl\s*=", bn)
        if ttls and not re.search(r"no-store|private|no-cache|uncacheable|cache-control", btxt, re.I):
            out.append(finding("VCL-015", evidence="unconditional beresp.ttl, Cache-Control ignored",
                               file=f, line=line_of(v.text, ttls[0])))
        for pos in _unconditional(v, r"set\s+beresp\.do_esi\s*=\s*true", bn):
            out.append(finding("VCL-019", evidence="beresp.do_esi = true (unconditional)", file=f,
                               line=line_of(v.text, pos)))
    for m in re.finditer(r"set\s+beresp\.(ttl|grace|keep)\s*=\s*([\d.]+\s*(?:ms|s|m|h|d|w|y)?)\s*;",
                         v.text):
        d = parse_duration(m.group(2))
        if d is None:
            continue
        if m.group(1) == "ttl" and d > 365 * 86400:
            out.append(finding("VCL-020", evidence="beresp.ttl = " + m.group(2), file=f,
                               line=line_of(v.text, m.start())))
        elif m.group(1) == "grace" and d > 7 * 86400:
            out.append(finding("VCL-021", evidence="beresp.grace = " + m.group(2), file=f,
                               line=line_of(v.text, m.start())))
    for pos in _unconditional(v, r"return\s*\(\s*pipe\s*\)", "vcl_recv"):
        out.append(finding("VCL-022", evidence="return (pipe) (unconditional)", file=f,
                           line=line_of(v.text, pos)))
    for pos in _anywhere(v, r"return\s*\(\s*pipe\s*\)", "vcl_recv"):
        hdr = " ".join(h for h, _ in v.chain(pos))
        if hdr and re.search(r"req\.method\s*!=|!\s*\(\s*req\.method|req\.http\.(host|user-agent)", hdr, re.I):
            out.append(finding("VCL-022", evidence="pipe on " + hdr[:80], file=f,
                               line=line_of(v.text, pos), severity="low"))
    if re.search(r"return\s*\(\s*pipe\s*\)", v.masked):
        pipe = v.sub_text("vcl_pipe")
        if not re.search(r"bereq\.http\.connection\s*=\s*\"close\"", pipe, re.I):
            out.append(finding("VCL-023", evidence="vcl_pipe without Connection: close", file=f))
    hsh = v.sub("vcl_hash")
    if hsh:
        htxt = v.sub_text("vcl_hash")
        returns = re.search(r"return\s*\(\s*(lookup|hash)\s*\)", htxt)
        if "hash_data" in htxt and returns and not re.search(r"req\.http\.host|server\.ip|bereq\.http\.host",
                                                             htxt, re.I):
            out.append(finding("VCL-017", evidence="vcl_hash: no host/server.ip", file=f,
                               line=line_of(v.text, hsh[0].start)))
    htxt_all = v.sub_text("vcl_hash")
    for hdr in ("X-Forwarded-Host", "X-Original-URL", "X-Rewrite-URL", "X-Forwarded-Scheme",
                "X-Host", "X-HTTP-Method-Override"):
        used = re.search(r"req\.http\." + re.escape(hdr) + r"\b", v.text, re.I)
        stripped = re.search(r"unset\s+req\.http\." + re.escape(hdr) + r"\s*;", v.text, re.I)
        if used and not stripped and hdr.lower() not in htxt_all.lower():
            out.append(finding("VCL-018", evidence="req.http." + hdr + " used but not hashed/stripped",
                               file=f, line=line_of(v.text, used.start())))
    return out

_SENSITIVE_HDR_RE = re.compile(r"req\.http\.(authorization|cookie|proxy-authorization|x-api-key|"
                               r"x-auth-token|x-access-token|[\w-]*token[\w-]*|[\w-]*secret[\w-]*)", re.I)

def check_vcl_headers(v: Vcl, f: str, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    recv = v.sub_text("vcl_recv")
    if v.sub("vcl_recv") and not re.search(r"unset\s+req\.http\.proxy\s*;", recv, re.I):
        out.append(finding("VCL-030", evidence="no `unset req.http.proxy`", file=f,
                           line=line_of(v.text, v.sub("vcl_recv")[0].start)))
    deliver = v.sub_text("vcl_deliver")
    if v.sub("vcl_recv"):
        leaks = [h for h in ("Via", "X-Varnish", "Server", "X-Powered-By")
                 if not re.search(r"unset\s+resp\.http\." + h + r"\s*;", deliver, re.I)]
        if len(leaks) >= 3:
            out.append(finding("VCL-031", evidence="not removed: " + ", ".join(leaks), file=f))
    for m in re.finditer(r"set\s+resp\.http\.([\w-]+)\s*=\s*([^;]*);", v.text):
        rhs = m.group(2)
        if re.search(r"beresp\.backend\.name|req\.backend_hint|obj\.hits|backend\.ip|bereq\.backend|"
                     r"server\.hostname|server\.identity|req\.xid", rhs, re.I):
            g = v.guard_text(m.start())
            if not [r for r in v.acl_refs(g) if not _SPOOFABLE_SUBJECT_RE.search(r[0])]:
                out.append(finding("VCL-032", evidence="resp.http." + m.group(1) + " = " + rhs.strip()[:60],
                                   file=f, line=line_of(v.text, m.start())))
    for m in re.finditer(r"std\.(log|syslog)\s*\(([^;]*)\)\s*;", v.text):
        hm = _SENSITIVE_HDR_RE.search(m.group(2))
        if hm:
            out.append(finding("VCL-033", evidence="std." + m.group(1) + "(... " + hm.group(0) + " ...)",
                               file=f, line=line_of(v.text, m.start())))
    for m in re.finditer(r"\bsynthetic\s*\(([\s\S]*?)\)\s*;", v.text):
        if re.search(r"req\.url|req\.http\.|bereq\.url|bereq\.http\.", m.group(1)):
            out.append(finding("VCL-034", evidence="synthetic(... request data ...)", file=f,
                               line=line_of(v.text, m.start())))
    for name, props in v.backends.items():
        host = props.get("host", "")
        port = props.get("port", "80")
        ln = int(props.get("_line", "0"))
        cls = addr_class(host) if host else "empty"
        if cls == "public" and port not in ("443", "8443"):
            out.append(finding("VCL-035", evidence="backend " + name + " " + host + ":" + port,
                               file=f, line=ln))
        if "probe" not in props and not v.probes and host:
            out.append(finding("VCL-036", evidence="backend " + name, file=f, line=ln))
    return out

def check_vcl_code(v: Vcl, f: str, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    vm = re.search(r"^\s*vcl\s+(\d+\.\d+)\s*;", v.text, re.M)
    is_main = bool(v.subs) and any(s.name.startswith("vcl_") for s in v.subs)
    if not vm and is_main:
        out.append(finding("VCL-040", evidence="no `vcl 4.x;` line", file=f, line=1))
    elif vm and version_tuple(vm.group(1)) < (4, 0, 0):
        out.append(finding("VCL-040", evidence="vcl " + vm.group(1), file=f,
                           line=line_of(v.text, vm.start())))
    legacy = []
    for pat, lbl in ((r"\breq\.request\b", "req.request"), (r"\bpurge\s*;", "purge;"),
                     (r"\berror\s+\d{3}\b", "error NNN"), (r"\bbereq\.request\b", "bereq.request"),
                     (r"\bbaresp\b|\bberesp\.cacheable\b", "beresp.cacheable"),
                     (r"\bsub\s+vcl_fetch\b", "vcl_fetch"), (r"\bsub\s+vcl_error\b", "vcl_error"),
                     (r"\bset\s+obj\.ttl\b", "obj.ttl")):
        mm = re.search(pat, v.masked)
        if mm:
            legacy.append((lbl, line_of(v.text, mm.start())))
    if legacy:
        out.append(finding("VCL-041", evidence=", ".join(x for x, _ in legacy), file=f,
                           line=legacy[0][1]))
    for m in re.finditer(r"(?<![\w])C\{", v.text):
        out.append(finding("VCL-042", evidence="C{ … }C", file=f, line=line_of(v.text, m.start())))
    return out

def audit_vcl(text: str, path: Path, ctx: Ctx) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    f = ctx.disp(path)
    v = Vcl(text, f)
    out: List[Dict[str, Any]] = []
    if ctx.check_perms and is_world_writable(path):
        out.append(finding("VNX-030", evidence=f + " mode " + mode_str(path), file=f))
    out += check_vcl_code(v, f, ctx)
    out += check_vcl_access(v, f, ctx)
    out += check_vcl_cache(v, f, ctx)
    out += check_vcl_headers(v, f, ctx)
    vm = re.search(r"^\s*vcl\s+(\d+\.\d+)\s*;", v.text, re.M)
    summ = {
        "service": "vcl", "vcl_version": vm.group(1) if vm else "<none>",
        "subs": ", ".join(sorted({s.name for s in v.subs})) or "<none>",
        "acls": ", ".join(n + "(" + str(len(e)) + ")" for n, e in v.acls.items()) or "<none>",
        "backends": ", ".join(n + "=" + p.get("host", "?") for n, p in v.backends.items()) or "<none>",
    }
    return out, summ

# ═══════════════════════════════════════════════════════════════
# CLASSIFICATION / DISCOVERY
# ═══════════════════════════════════════════════════════════════
