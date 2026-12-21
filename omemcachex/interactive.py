from __future__ import annotations

import sys
import textwrap
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit_engine import audit_targets, filter_min
from .classify import discover, discover_dir
from .colours import C, clear, color, no_color, pause, terminal_width
from .config_store import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .constants import __author__, __version__, __website__
from .context import Ctx
from .demo import run_demo
from .exports import _safe_name, offer_clipboard, offer_export, offer_save
from .finding_model import CATEGORIES, SEVERITIES, _SEV_COLOR, _SEV_PENALTY, sev_label
from .rendering import render_result
from .rule_registry import RULES
from .templates import TEMPLATES
from .ui_primitives import ask, banner, confirm, err, hint, info, menu_choice, ok, print_header, section, spinner_run, table, warn

_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err(f"Not a directory: {p}")
        return None
    if not must_dir and not p.exists():
        err(f"Not found: {p}")
        return None
    return p

def _run_and_show(paths: List[Path], ctx: Ctx, label: str = "") -> None:
    if not paths:
        warn("Nothing to audit.")
        return
    info(f"Auditing {len(paths)} file(s) — read-only, offline.")
    res = spinner_run(lambda: audit_targets(paths, ctx), "auditing")
    _LAST.clear(); _LAST.update(res)
    shown = filter_min(res, CONFIG.get("min_severity", "info"))
    render_result(shown, verbose=True)
    offer_export(shown, label)

def module_audit_file() -> None:
    print_header("Audit File(s)")
    hint("memcached.conf, sysconfig/default, *.service, stats export, /etc/default/varnish,")
    hint("varnish.params, *.vcl or the -S secret file. A directory is walked recursively.")
    p = _ask_path("Path to file or directory")
    if not p:
        return
    ctx = Ctx()
    paths = [p] if p.is_file() else discover_dir(p)
    _run_and_show(paths, ctx, _safe_name(str(p)))

def module_audit_root() -> None:
    print_header("Audit Offline Root")
    hint("Mounted image / container rootfs / backup tree. Paths inside configs are resolved")
    hint("relative to this root (secret files, authfiles, VCL from -f, sasldb).")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    found = spinner_run(lambda: discover(ctx.root or p), "discovering")
    ok(f"Discovered {len(found)} candidate file(s).")
    _run_and_show(found, ctx, _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan This Host")
    hint("Reads well-known paths under / only; nothing is executed or contacted.")
    ctx = Ctx()
    found = spinner_run(lambda: discover(Path("/")), "discovering")
    if not found:
        warn("No Memcached / Varnish configuration found on this host.")
        return
    for p in found:
        info(str(p))
    _run_and_show(found, ctx, "localhost")

def explain_rule(rid: str) -> Optional[str]:
    r = RULES.get(rid.strip().upper())
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "Severity : " + r["severity"],
         "Category : " + CATEGORIES.get(r["category"], r["category"]),
         "CWE      : " + (r["cwe"] or "-"),
         "ATT&CK   : " + (r["mitre"] or "-"),
         "",
         "Why it matters:",
         textwrap.fill(r["description"], 76, initial_indent="  ", subsequent_indent="  "),
         "",
         "Remediation:",
         textwrap.fill(r["remediation"], 76, initial_indent="  ", subsequent_indent="  ")]
    return "\n".join(L)

def module_explain() -> None:
    print_header("Explain a Rule")
    rid = ask("Rule ID (e.g. MCX-004, VNX-001, VCL-003)").upper()
    txt = explain_rule(rid)
    if not txt:
        cands = [k for k in RULES if rid and rid in k]
        err(f"Unknown rule '{rid}'." + (" Did you mean: " + ", ".join(cands[:8]) if cands else ""))
        return
    print()
    for i, ln in enumerate(txt.splitlines()):
        print("  " + (color(ln, C.BOLD + C.CYAN) if i == 0 else ln))

def module_rules() -> None:
    print_header(f"Rule Catalogue ({len(RULES)} rules)")
    rows = [[r["id"], color(r["severity"].upper(), _SEV_COLOR[r["severity"]]), r["category"],
             r["title"], " ".join(x for x in (r["cwe"], r["mitre"]) if x)] for r in RULES.values()]
    table(["ID", "Sev", "Category", "Title", "Refs"], rows, max_col=60)
    if confirm("Export catalogue?"):
        from .cli import _list_rules_text
        offer_save(_list_rules_text("md"), "omemcachex-rules.md", ask_first=False)

def module_demo() -> None:
    print_header("Self-Test Demo")
    rc = spinner_run(lambda: run_demo(verbose=False), "self-test")
    run_demo(verbose=True) if rc != 0 or confirm("Show demo details?", True) else None

def module_hardening_template() -> None:
    print_header("Hardened Templates")
    ch = menu_choice({k: v[0] for k, v in TEMPLATES.items()}, "Template")
    if not ch:
        return
    name, body = TEMPLATES[ch]
    print()
    for ln in body.splitlines():
        print("  " + color(ln, C.GREEN if not ln.lstrip().startswith("#") else C.DIM))
    fname = {"1": "memcached.conf", "2": "varnish-override.conf", "3": "default.vcl"}[ch]
    offer_save(body, fname)
    offer_clipboard(body)

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored.")
            continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        elif isinstance(cur, int):
            v = ask(f"New value for {k}", str(cur))
            if not v.isdigit():
                err("Integer expected."); continue
            CONFIG[k] = int(v)
        else:
            choices = {"min_severity": SEVERITIES[:5], "fail_on": ["none"] + SEVERITIES[:5]}.get(k)
            v = ask(f"New value for {k}" + (" (" + "/".join(choices) + ")" if choices else ""), str(cur))
            if choices and v not in choices:
                err("Invalid value."); continue
            CONFIG[k] = v
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}  (saved to {_CONFIG_FILE})")

def module_about() -> None:
    print_header("About OMemcacheX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : GPL-3.0")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]} (diminishing for repeats)")
    print("  │ any critical caps the grade at E · 3+ high caps at D")
    print()
    hint("Offline by design: files are only read, never modified; no network traffic.")
    hint("Secrets (authfile passwords, -S secret, Basic credentials) are masked in all output.")
    hint("Audit only systems you own or are authorised to assess.")

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit File / Dir",    "memcached / varnish / VCL / stats export"),
    ("2",  C.GREEN,   "Audit Offline Root",  "discover & audit a mounted tree"),
    ("3",  C.GREEN,   "Scan This Host",      "well-known paths, read-only"),
    ("4",  C.CYAN,    "Explain Rule",        "CWE, ATT&CK, why & how to fix"),
    ("5",  C.MAGENTA, "Hardened Templates",  "memcached.conf · varnishd · VCL"),
    ("6",  C.MAGENTA, "Rule Catalogue",      "IDs, severity, CWE, ATT&CK"),
    ("7",  C.BLUE,    "Self-Test Demo",      "vulnerable vs hardened trees"),
    ("E",  C.BLUE,    "Export Last Report",  "TXT / MD / JSON / CSV / SARIF"),
    ("S",  C.YELLOW,  "Settings",            "thresholds, filters, save dir ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]

def module_export_last() -> None:
    if not _LAST:
        warn("Run an audit first.")
        return
    offer_export(_LAST)

_DISPATCH = {
    "1": module_audit_file,
    "2": module_audit_root,
    "3": module_scan_local,
    "4": module_explain,
    "5": module_hardening_template,
    "6": module_rules,
    "7": module_demo,
    "E": module_export_last,
    "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════
