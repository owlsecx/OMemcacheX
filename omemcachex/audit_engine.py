from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .classify import KIND_LABEL, classify
from .config_store import CONFIG
from .constants import __version__
from .context import Ctx, is_world_readable, is_world_writable, mode_str, read_text
from .finding import finding
from .finding_model import _SEV_RANK, sev_at_least
from .memcached_checks import _MC_VERSION_RE, audit_memcached, mc_summary
from .memcached_model import parse_mc_conf, parse_mc_stats, parse_mc_sysconfig, parse_mc_unit
from .scoring import compute_score, dedupe, sort_findings
from .ui_primitives import stamp
from .varnish_checks import audit_varnishd, check_vd_secret, vd_summary
from .varnish_model import _VD_VERSION_RE, parse_vd_default, parse_vd_unit
from .vcl_checks import audit_vcl

def audit_file(path: Path, ctx: Ctx, kind: Optional[str] = None,
               versions: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    t0 = time.time()
    f = ctx.disp(path)
    text = read_text(path)
    kind = kind or classify(path, text)
    findings: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {}
    service = "unknown"
    extra_vcl: List[str] = []
    versions = versions or {}
    if text is None:
        findings.append(finding("GEN-001", evidence="unreadable", file=f))
    elif kind in ("mc_conf", "mc_sysconfig", "mc_default", "mc_unit", "mc_stats"):
        service = "memcached"
        parser = {"mc_conf": parse_mc_conf, "mc_sysconfig": parse_mc_sysconfig,
                  "mc_default": parse_mc_sysconfig, "mc_unit": parse_mc_unit,
                  "mc_stats": parse_mc_stats}[kind]
        m = parser(text, f)
        if not m.version:
            vm = _MC_VERSION_RE.search(text)
            m.version = vm.group(1) if vm else versions.get("memcached", "")
        findings += audit_memcached(m, path, ctx)
        summary = mc_summary(m)
        kind = m.kind
    elif kind in ("vd_default", "vd_params", "vd_unit"):
        service = "varnish"
        m2 = parse_vd_unit(text, f) if kind == "vd_unit" else parse_vd_default(text, f)
        vm = _VD_VERSION_RE.search(text)
        m2.version = vm.group(1) if vm else versions.get("varnish", "")
        findings += audit_varnishd(m2, path, ctx)
        summary = vd_summary(m2)
        extra_vcl = [x for x in m2.all("f") if x and not x.startswith("$")]
        kind = m2.kind
    elif kind == "vcl":
        service = "varnish"
        fs, summary = audit_vcl(text, path, ctx)
        findings += fs
    elif kind == "vd_secret":
        service = "varnish"
        findings += check_vd_secret(str(path) if ctx.root is None else ctx.disp(path), f, 0, ctx)
        summary = {"service": "varnish", "secret_mode": mode_str(path)}
    elif kind == "sasl":
        service = "memcached"
        if ctx.check_perms and (is_world_writable(path) or is_world_readable(path)):
            findings.append(finding("MCX-015", evidence=f + " mode " + mode_str(path), file=f))
        summary = {"service": "memcached", "sasl_conf": f}
    else:
        findings.append(finding("GEN-001", evidence="not a Memcached/Varnish artefact", file=f))
    findings = sort_findings(dedupe(findings))
    real = [x for x in findings if x["severity"] not in ("info", "pass")]
    if not real and service != "unknown":
        findings.append(finding("GEN-003", file=f))
    return {
        "target": f, "kind": kind, "kind_label": KIND_LABEL.get(kind, kind), "service": service,
        "summary": summary, "findings": findings, "score": compute_score(findings),
        "elapsed": round(time.time() - t0, 3), "_vcl": extra_vcl,
    }

def audit_targets(paths: List[Path], ctx: Ctx, versions: Optional[Dict[str, str]] = None,
                  kind: Optional[str] = None) -> Dict[str, Any]:
    reports: List[Dict[str, Any]] = []
    done: Set[str] = set()
    queue: List[Path] = list(paths)
    while queue:
        p = queue.pop(0)
        try:
            key = str(p.resolve())
        except OSError:
            key = str(p)
        if key in done:
            continue
        done.add(key)
        rep = audit_file(p, ctx, kind if p in paths else None, versions)
        if CONFIG.get("follow_vcl", True):
            for v in rep.get("_vcl", []):
                vp = ctx.real(v)
                if vp.is_file():
                    queue.append(vp)
        rep.pop("_vcl", None)
        reports.append(rep)
    allf = [f for r in reports for f in r["findings"]]
    return {
        "tool": "OMemcacheX", "version": __version__, "generated": stamp(),
        "root": str(ctx.root) if ctx.root else "", "reports": reports,
        "overall": compute_score(allf),
    }

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if not min_sev or min_sev == "info":
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        rr = dict(r)
        rr["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)
                          or f["severity"] == "pass"]
        out["reports"].append(rr)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    worst = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(worst, 0):
                worst = f["severity"]
    return worst

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════
