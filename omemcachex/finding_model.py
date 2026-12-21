from __future__ import annotations

from typing import Dict, List

from .colours import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 9, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}   # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "mc-network":   "Memcached · Network Exposure",
    "mc-auth":      "Memcached · Authentication",
    "mc-tls":       "Memcached · TLS",
    "mc-privilege": "Memcached · Privileges",
    "mc-resources": "Memcached · Resource Limits",
    "mc-commands":  "Memcached · Dangerous Commands",
    "mc-files":     "Memcached · Files & Units",
    "vd-admin":     "Varnish · Admin CLI & Secret",
    "vd-daemon":    "Varnish · varnishd Parameters",
    "vd-files":     "Varnish · Files & Units",
    "vcl-access":   "VCL · Access Control (PURGE/BAN)",
    "vcl-cache":    "VCL · Caching Safety",
    "vcl-headers":  "VCL · Headers & Disclosure",
    "vcl-code":     "VCL · Code & Syntax",
    "version":      "Version / Known CVEs",
    "parser":       "Input Hygiene",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (id → metadata; CWE + MITRE ATT&CK mapping)
# ═══════════════════════════════════════════════════════════════
