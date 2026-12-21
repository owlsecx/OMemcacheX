from __future__ import annotations

import csv
import io
import json
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from .colours import C, color
from .config_store import CONFIG, _APP_DIR
from .constants import __version__, __website__
from .finding_model import SEVERITIES, _SARIF_LEVEL
from .rule_registry import RULES
from .ui_primitives import err, info, ok, warn

def report_to_txt(result: Dict[str, Any]) -> str:
    L: List[str] = []
    L.append("OMemcacheX " + __version__ + " — Memcached & Varnish Cache configuration audit")
    L.append("Generated: " + result["generated"] + "   Website: " + __website__)
    if result.get("root"):
        L.append("Root     : " + result["root"])
    L.append("=" * 78)
    for r in result["reports"]:
        sc = r["score"]
        L.append("")
        L.append("TARGET: " + r["target"] + "   type=" + r["kind_label"] + "   score=" +
                 str(sc["score"]) + "/100 grade=" + sc["grade"])
        L.append("-" * 78)
        for k, v in (r.get("summary") or {}).items():
            L.append("  " + k.ljust(14) + ": " + str(v))
        for f in r["findings"]:
            loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
            L.append("  [" + f["severity"].upper() + "] " + f["rule"] + " " + f["title"])
            if f["evidence"]:
                L.append("      evidence : " + f["evidence"])
            if loc:
                L.append("      location : " + loc)
            if f["cwe"] or f["mitre"]:
                L.append("      refs     : " + " ".join(x for x in (f["cwe"], f["mitre"]) if x))
            if f["fix"] and f["severity"] not in ("info", "pass"):
                L.append("      fix      : " + f["fix"])
    ov = result["overall"]
    L.append("")
    L.append("=" * 78)
    L.append("OVERALL: " + str(ov["score"]) + "/100 grade " + ov["grade"] + "  " +
             ", ".join(k + "=" + str(v) for k, v in ov["counts"].items() if v))
    return "\n".join(L) + "\n"

def _md_esc(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(result: Dict[str, Any]) -> str:
    L: List[str] = ["# OMemcacheX audit report", ""]
    L.append("*Generated " + result["generated"] + " by OMemcacheX " + __version__ +
             " — " + __website__ + "*")
    L.append("")
    ov = result["overall"]
    L.append("**Overall:** " + str(ov["score"]) + "/100 — grade **" + ov["grade"] + "**")
    L.append("")
    L.append("| Severity | Count |")
    L.append("|---|---|")
    for s in SEVERITIES[:5]:
        L.append("| " + s + " | " + str(ov["counts"].get(s, 0)) + " |")
    for r in result["reports"]:
        sc = r["score"]
        L.append("")
        L.append("## " + _md_esc(r["target"]))
        L.append("")
        L.append("Type: `" + r["kind_label"] + "` · Score: **" + str(sc["score"]) +
                 "** · Grade: **" + sc["grade"] + "**")
        L.append("")
        L.append("| Sev | Rule | Finding | Evidence | Location | CWE | ATT&CK |")
        L.append("|---|---|---|---|---|---|---|")
        for f in r["findings"]:
            loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
            L.append("| " + f["severity"] + " | " + f["rule"] + " | " + _md_esc(f["title"]) +
                     " | " + _md_esc(f["evidence"]) + " | " + _md_esc(loc) + " | " +
                     f["cwe"] + " | " + f["mitre"] + " |")
        fixes = [f for f in r["findings"] if f["severity"] not in ("info", "pass")]
        if fixes:
            L.append("")
            L.append("### Remediation")
            L.append("")
            done: Set[str] = set()
            for f in fixes:
                if f["rule"] in done:
                    continue
                done.add(f["rule"])
                L.append("- **" + f["rule"] + " " + _md_esc(f["title"]) + "** — " + _md_esc(f["fix"]))
    return "\n".join(L) + "\n"

def report_to_json(result: Dict[str, Any]) -> str:
    return json.dumps(result, indent=2, default=str)

def report_to_csv(result: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["target", "service", "rule", "severity", "category", "title", "evidence", "file",
                "line", "cwe", "mitre", "remediation"])
    for r in result["reports"]:
        for f in r["findings"]:
            w.writerow([r["target"], r["service"], f["rule"], f["severity"], f["category"],
                        f["title"], f["evidence"], f["file"], f["line"], f["cwe"], f["mitre"],
                        f["fix"]])
    return buf.getvalue()

def report_to_sarif(result: Dict[str, Any]) -> str:
    used: List[str] = []
    for r in result["reports"]:
        for f in r["findings"]:
            if f["rule"] not in used:
                used.append(f["rule"])
    rules = []
    for rid in used:
        m = RULES.get(rid, {})
        tags = [t for t in (m.get("cwe", ""), ("attack/" + m["mitre"]) if m.get("mitre") else "",
                            m.get("category", "")) if t]
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", m.get("title", rid).title())[:60],
            "shortDescription": {"text": m.get("title", rid)},
            "fullDescription": {"text": m.get("description", "")},
            "help": {"text": m.get("remediation", "")},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(m.get("severity", "info"), "note")},
            "properties": {"tags": tags, "security-severity": str(
                {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 3.0}.get(
                    m.get("severity", ""), 0.0))},
        })
    results = []
    for r in result["reports"]:
        for f in r["findings"]:
            if f["severity"] == "pass":
                continue
            loc: Dict[str, Any] = {"physicalLocation": {"artifactLocation": {
                "uri": (f["file"] or r["target"]).lstrip("/")}}}
            if f["line"]:
                loc["physicalLocation"]["region"] = {"startLine": f["line"]}
            results.append({
                "ruleId": f["rule"], "ruleIndex": used.index(f["rule"]),
                "level": _SARIF_LEVEL.get(f["severity"], "note"),
                "message": {"text": f["title"] + (" — " + f["evidence"] if f["evidence"] else "")},
                "locations": [loc],
                "properties": {"severity": f["severity"], "cwe": f["cwe"], "mitre": f["mitre"]},
            })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "OMemcacheX", "version": __version__,
                                      "informationUri": "https://" + __website__,
                                      "rules": rules}},
                  "results": results}],
    }
    return json.dumps(doc, indent=2)

EXPORTERS: Dict[str, Tuple[Any, str]] = {
    "txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"),
    "json": (report_to_json, ".json"), "csv": (report_to_csv, ".csv"),
    "sarif": (report_to_sarif, ".sarif"),
}

# ═══════════════════════════════════════════════════════════════
# SAVE / CLIPBOARD
# ═══════════════════════════════════════════════════════════════

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")

def offer_export(result: Dict[str, Any], label: str = "") -> None:
    """Format picker → save chooser."""
    if not result or not result.get("reports"):
        return
    print()
    try:
        if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
            return
    except EOFError:
        return
    print()
    keys = list(EXPORTERS)
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k.upper()}")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    key = keys[int(fmt) - 1] if fmt.isdigit() and 1 <= int(fmt) <= len(keys) else "txt"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = "omemcachex-" + (label or _safe_name(result["reports"][0]["target"])) + "-" + ts
    fn, ext = EXPORTERS[key]
    data = fn(result)
    offer_save(data, base + ext, ask_first=False)
    offer_clipboard(data)

def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", Path(s).name or "report")[:60]

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════
