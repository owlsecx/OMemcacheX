from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import List, Optional

from .config_store import CONFIG

class Ctx:
    """Audit context. `root` maps absolute paths found in configs into an offline tree."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None
        self.check_perms: bool = bool(CONFIG.get("check_perms", True))
        self.show_secrets: bool = bool(CONFIG.get("show_secrets", False))
        self.notes: List[str] = []

    def real(self, p: str) -> Path:
        q = Path(p).expanduser()
        if self.root and q.is_absolute():
            return self.root / str(q).lstrip("/")
        return q

    def disp(self, p: Path) -> str:
        s = str(p)
        if self.root:
            r = str(self.root)
            if s.startswith(r):
                return "/" + s[len(r):].lstrip("/")
        return s

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)

def is_group_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IRGRP)

def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)

_SHARED_DIRS = ("/tmp", "/var/tmp", "/dev/shm")

def in_shared_dir(path: str, ctx: Optional[Ctx] = None) -> bool:
    """True when `path` lives in a classic world-writable location or its parent is o+w."""
    norm = os.path.normpath(path)
    for d in _SHARED_DIRS:
        if norm == d or norm.startswith(d + "/"):
            return True
    if ctx is not None:
        parent = ctx.real(os.path.dirname(norm) or "/")
        if parent.exists() and is_world_writable(parent) and not (file_mode(parent) or 0) & stat.S_ISVTX:
            return True
    return False

def read_text(p: Path, cap: int = 2_000_000) -> Optional[str]:
    try:
        with open(p, "rb") as f:
            data = f.read(cap)
        return data.decode("utf-8", errors="replace")
    except OSError:
        return None

# ═══════════════════════════════════════════════════════════════
# SECRETS
# ═══════════════════════════════════════════════════════════════
