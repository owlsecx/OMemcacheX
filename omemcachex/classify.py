from __future__ import annotations

import glob
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .config_store import CONFIG
from .context import read_text

KIND_LABEL: Dict[str, str] = {
    "mc_conf": "memcached.conf (flag lines)", "mc_sysconfig": "sysconfig/default env",
    "mc_default": "memcached default env", "mc_unit": "memcached systemd unit",
    "mc_stats": "memcached stats export", "vd_default": "varnish DAEMON_OPTS env",
    "vd_params": "varnish.params", "vd_unit": "varnishd systemd unit", "vcl": "VCL",
    "vd_secret": "varnish -S secret", "sasl": "SASL memcached.conf", "unknown": "unknown",
}

def classify(path: Path, text: Optional[str]) -> str:
    name = path.name.lower()
    full = str(path).lower()
    if text is None:
        return "unknown"
    if name.endswith(".vcl") or re.search(r"^\s*vcl\s+\d+\.\d+\s*;", text, re.M) or \
            re.search(r"\bsub\s+vcl_\w+\s*\{", text):
        return "vcl"
    if "sasl" in full and re.search(r"^\s*(mech_list|sasldb_path|pwcheck_method)\s*:", text, re.M):
        return "sasl"
    if re.search(r"^STAT\s+\S+", text, re.M):
        return "mc_stats"
    if re.search(r"^\s*\[(Service|Unit)\]", text, re.M) or name.endswith((".service",)) or \
            (full.endswith(".conf") and ".service.d/" in full):
        if re.search(r"varnishd", text):
            return "vd_unit"
        if re.search(r"memcached", text) or "memcached" in full:
            return "mc_unit"
        return "vd_unit" if "varnish" in full else ("mc_unit" if "memcached" in full else "unknown")
    if name == "secret" or (name.endswith(".secret") and "varnish" in full):
        return "vd_secret"
    if re.search(r"^\s*(DAEMON_OPTS|VARNISH_[A-Z_]+)\s*=", text, re.M) and \
            ("varnish" in full or "VARNISH" in text or re.search(r"-[aTSfsj]\s", text)):
        if "memcached" not in full:
            return "vd_default"
    if "memcached" in full or re.search(r"^\s*(CACHESIZE|MAXCONN)\s*=", text, re.M):
        if re.search(r"^\s*(?:export\s+)?[A-Z_]+=", text, re.M):
            return "mc_sysconfig"
        if re.search(r"^\s*-{1,2}[A-Za-z]", text, re.M):
            return "mc_conf"
    if "varnish" in full and re.search(r"^\s*(?:export\s+)?[A-Z_]+=", text, re.M):
        return "vd_default"
    return "unknown"

_DISCOVERY_GLOBS: Tuple[str, ...] = (
    "etc/memcached.conf", "etc/memcached*.conf", "etc/memcached/*.conf",
    "etc/sysconfig/memcached*", "etc/default/memcached*", "etc/conf.d/memcached*",
    "etc/sasl2/memcached.conf", "usr/lib/sasl2/memcached.conf",
    "etc/systemd/system/memcached*.service", "etc/systemd/system/memcached*.service.d/*.conf",
    "lib/systemd/system/memcached*.service", "usr/lib/systemd/system/memcached*.service",
    "etc/default/varnish*", "etc/sysconfig/varnish*", "etc/varnish/varnish.params",
    "etc/varnish/*.vcl", "etc/varnish/**/*.vcl", "etc/varnish/secret",
    "etc/systemd/system/varnish*.service", "etc/systemd/system/varnish*.service.d/*.conf",
    "lib/systemd/system/varnish*.service", "usr/lib/systemd/system/varnish*.service",
)

def discover(root: Path, limit: Optional[int] = None) -> List[Path]:
    limit = limit or int(CONFIG.get("max_files", 400))
    found: List[Path] = []
    seen: Set[str] = set()
    for g in _DISCOVERY_GLOBS:
        for s in sorted(glob.glob(str(root / g), recursive=True)):
            p = Path(s)
            if not p.is_file():
                continue
            k = str(p.resolve())
            if k in seen:
                continue
            seen.add(k)
            found.append(p)
            if len(found) >= limit:
                return found
    return found

def discover_dir(d: Path, limit: Optional[int] = None) -> List[Path]:
    """Recursive walk of an arbitrary directory for anything classifiable."""
    limit = limit or int(CONFIG.get("max_files", 400))
    out: List[Path] = []
    for p in sorted(d.rglob("*")):
        if len(p.relative_to(d).parts) > int(CONFIG.get("max_depth", 8)) or not p.is_file():
            continue
        low = str(p).lower()
        if (low.endswith((".vcl", ".stats", ".service")) or "memcache" in low or "varnish" in low) \
                and p.stat().st_size < 2_000_000 and classify(p, read_text(p, 200_000)) != "unknown":
            out.append(p)
        if len(out) >= limit:
            break
    return out

# ═══════════════════════════════════════════════════════════════
# SCORING
# ═══════════════════════════════════════════════════════════════
