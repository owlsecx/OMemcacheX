from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from pathlib import Path
from typing import List, Optional

from .audit_engine import audit_targets, filter_min, worst_severity
from .classify import KIND_LABEL, discover, discover_dir
from .colours import set_no_color
from .config_store import CONFIG
from .constants import __version__, __website__
from .context import Ctx
from .demo import run_demo
from .exports import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .interactive import explain_rule
from .rendering import render_result
from .rule_registry import RULES
from .templates import TEMPLATES

_EPILOG = """examples:
  OMemcacheX --file /etc/memcached.conf                audit one file
  OMemcacheX --file /etc/varnish/default.vcl --file /etc/default/varnish
  OMemcacheX --file stats-settings.txt --type mc_stats  force the input type
  OMemcacheX --root /mnt/image                         discover & audit an offline tree
  OMemcacheX --scan                                    discover configs on this host
  OMemcacheX --root /mnt/img --format sarif -o omemcachex.sarif
  OMemcacheX --file memcached.conf --min-severity medium --fail-on high
  OMemcacheX --list-rules --format md
  OMemcacheX --explain MCX-004
  OMemcacheX --template vcl
  OMemcacheX --demo                                    self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    if fmt == "json":
        return json.dumps(list(RULES.values()), indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cwe", "mitre", "remediation"])
        for r in RULES.values():
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cwe"], r["mitre"],
                        r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in RULES.values():
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in RULES.values():
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(14) +
                 r["title"] + ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]"
                               if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

_TEMPLATE_KEYS = {"memcached": "1", "varnish": "2", "vcl": "3"}

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OMemcacheX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OMemcacheX — offline Memcached & Varnish Cache configuration hardening auditor")
    parser.add_argument("-c", "--file", "--conf", dest="files", metavar="FILE", action="append",
                        help="file or directory to audit (repeatable)")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover configs & resolve paths inside it")
    parser.add_argument("--scan", action="store_true", help="discover configs on this host (or under --root)")
    parser.add_argument("--type", choices=sorted(k for k in KIND_LABEL if k != "unknown"),
                        help="force input type for --file arguments")
    parser.add_argument("--mc-version", metavar="X.Y.Z", help="memcached version for CVE checks")
    parser.add_argument("--varnish-version", metavar="X.Y.Z", help="Varnish version for CVE checks")
    parser.add_argument("--min-severity", choices=SEVERITIES[:5], help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file-permission checks")
    parser.add_argument("--no-follow-vcl", action="store_true", help="do not audit VCL referenced by -f")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. MCX-004)")
    parser.add_argument("--template", choices=sorted(_TEMPLATE_KEYS), help="print a hardened template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OMemcacheX {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.no_follow_vcl:
        CONFIG["follow_vcl"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    fmt = "json" if args.json else ("sarif" if args.sarif else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(TEMPLATES[_TEMPLATE_KEYS[args.template]][1], args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    for v in (args.mc_version, args.varnish_version):
        if v and not re.fullmatch(r"\d+\.\d+(\.\d+)?", v):
            parser.error("versions must look like X.Y or X.Y.Z")
    versions = {"memcached": args.mc_version or "", "varnish": args.varnish_version or ""}
    ctx = Ctx(args.root)
    paths: List[Path] = []
    for c in args.files or []:
        p = ctx.real(c) if (ctx.root and c.startswith("/") and
                            not Path(c).expanduser().exists()) else Path(c).expanduser()
        if p.is_dir():
            paths += discover_dir(p)
        elif p.is_file():
            paths.append(p)
        else:
            print(f"[ERROR] not found: {c}", file=sys.stderr)
            return 1
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        found = discover(base)
        known = {str(x.resolve()) for x in paths}
        paths += [x for x in found if str(x.resolve()) not in known]
        if not found:
            print(f"[!] no Memcached / Varnish configs discovered under {base}", file=sys.stderr)
    if not paths:
        if args.root or args.scan:
            return 0
        parser.print_help()
        return 0

    result = audit_targets(paths, ctx, versions=versions, kind=args.type)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════
