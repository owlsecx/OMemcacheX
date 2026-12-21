from __future__ import annotations

from typing import Any, Dict, List, Optional, Set

from .colours import C, color
from .finding_model import _SEV_COLOR, sev_label
from .scoring import grade_color, sort_findings
from .ui_primitives import ok, print_header, section, table, wrap_print

def score_bar(score: int, width: int = 24) -> str:
    filled = int(width * score / 100)
    clr = C.GREEN if score >= 75 else (C.YELLOW if score >= 50 else C.RED)
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_summary(rep: Dict[str, Any]) -> None:
    s = rep.get("summary") or {}
    if not s:
        return
    section("Summary — " + rep["kind_label"])
    for k, v in s.items():
        print(f"  │ {color(k.replace('_', ' '), C.DIM):<30} {color(str(v), C.WHITE)}")

def render_findings(rep: Dict[str, Any], verbose: bool = True,
                    categories: Optional[List[str]] = None) -> None:
    fs = [f for f in rep["findings"] if not categories or f["category"] in categories]
    section("Findings (" + str(len(fs)) + ")")
    if not fs:
        ok("No findings in this view.")
        return
    for f in fs:
        loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
        print(f"  {sev_label(f['severity'])} {color(f['rule'], C.MAGENTA)}  {color(f['title'], C.WHITE)}")
        if f["evidence"]:
            print(f"        {color('evidence', C.DIM)} {color(f['evidence'], C.CYAN)}")
        if verbose:
            if loc:
                print(f"        {color('location', C.DIM)} {loc}")
            refs = " ".join(x for x in (f["cwe"], f["mitre"]) if x)
            if refs:
                print(f"        {color('refs    ', C.DIM)} {refs}")
            if f["fix"] and f["severity"] not in ("info", "pass"):
                print(f"        {color('fix     ', C.DIM)} {color(f['fix'], C.GREEN)}")

def render_score(sc: Dict[str, Any], label: str = "Score") -> None:
    g = sc["grade"]
    print()
    print(f"  {color(label, C.BOLD)}  {score_bar(sc['score'])}  "
          f"{color(str(sc['score']) + '/100', C.WHITE)}  grade {color(g, grade_color(g))}")
    cnt = "  ".join(color(k + "=" + str(v), _SEV_COLOR[k]) for k, v in sc["counts"].items()
                    if v and k != "pass")
    if cnt:
        print("  " + cnt)

def render_report(rep: Dict[str, Any], verbose: bool = True) -> None:
    print_header(rep["target"] + "  [" + rep["service"] + "]")
    render_summary(rep)
    render_findings(rep, verbose=verbose)
    render_score(rep["score"], "Target score")

def render_result(result: Dict[str, Any], verbose: bool = True) -> None:
    for r in result["reports"]:
        render_report(r, verbose)
    if len(result["reports"]) > 1:
        print_header("Overall")
        rows = [[r["target"][-46:], r["service"], str(r["score"]["score"]),
                 color(r["score"]["grade"], grade_color(r["score"]["grade"]))]
                for r in result["reports"]]
        table(["Target", "Service", "Score", "Grade"], rows)
    render_score(result["overall"], "Overall score")
    acts = top_actions(result)
    if acts:
        section("Top actions")
        for i, f in enumerate(acts, 1):
            print(f"  {color(str(i) + '.', C.CYAN)} {color(f['rule'], C.MAGENTA)} {f['title']}")
            wrap_print(f["fix"], 8, C.GREEN)

def top_actions(result: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen: Set[str] = set()
    out: List[Dict[str, Any]] = []
    allf = sort_findings([f for r in result["reports"] for f in r["findings"]])
    for f in allf:
        if f["severity"] in ("info", "pass") or f["rule"] in seen:
            continue
        seen.add(f["rule"])
        out.append(f)
        if len(out) >= n:
            break
    return out

# ═══════════════════════════════════════════════════════════════
# EXPORTS  (TXT / Markdown / JSON / CSV / SARIF)
# ═══════════════════════════════════════════════════════════════
