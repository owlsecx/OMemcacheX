from __future__ import annotations

import re
from typing import Dict, List, Optional, Set, Tuple

def strip_vcl_comments(text: str) -> str:
    """Remove //, # and /* */ comments while keeping strings and line numbers intact."""
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if text.startswith('{"', i):
            end = text.find('"}', i + 2)
            end = n if end < 0 else end + 2
            out.append(text[i:end]); i = end; continue
        if ch == '"':
            end = i + 1
            while end < n and text[end] not in '"\n':
                end += 1
            out.append(text[i:end + 1]); i = end + 1; continue
        if text.startswith("C{", i):
            end = text.find("}C", i + 2)
            end = n if end < 0 else end + 2
            out.append(text[i:end]); i = end; continue
        if text.startswith("//", i) or ch == "#":
            end = text.find("\n", i)
            end = n if end < 0 else end
            i = end; continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append("\n" * text.count("\n", i, end)); i = end; continue
        out.append(ch); i += 1
    return "".join(out)

def mask_strings(text: str) -> str:
    """Blank string / inline-C contents (same length, newlines kept) so braces inside are ignored."""
    def blank(m: "re.Match[str]") -> str:
        return re.sub(r"[^\n]", " ", m.group(0))
    def rep(m: "re.Match[str]") -> str:
        s = m.group(0)
        return s[0] + " " * (len(s) - 2) + s[-1]
    t = re.sub(r'\{"[\s\S]*?"\}', blank, text)
    t = re.sub(r"C\{[\s\S]*?\}C", lambda m: "C" + blank(m)[1:], t)
    return re.sub(r'"[^"\n]*"', rep, t)

def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1

def match_brace(masked: str, open_pos: int) -> int:
    """Index of the '}' matching the '{' at open_pos, or -1."""
    depth = 0
    for i in range(open_pos, len(masked)):
        c = masked[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1

class Sub:
    def __init__(self, name: str, start: int, body_start: int, end: int) -> None:
        self.name = name
        self.start = start
        self.body_start = body_start
        self.end = end

class Vcl:
    """Parsed VCL file: comment-free text, string-masked text, subs, ACLs, backends."""

    def __init__(self, text: str, src: str) -> None:
        self.src = src
        self.raw = text
        self.text = strip_vcl_comments(text)
        self.masked = mask_strings(self.text)
        self.subs: List[Sub] = []
        self.acls: Dict[str, List[Tuple[str, bool, int]]] = {}
        self.backends: Dict[str, Dict[str, str]] = {}
        self.probes: Set[str] = set()
        self.balanced = self.masked.count("{") == self.masked.count("}")
        self._parse()

    def _parse(self) -> None:
        for m in re.finditer(r"\bsub\s+([A-Za-z_][\w.]*)\s*\{", self.masked):
            ob = m.end() - 1
            end = match_brace(self.masked, ob)
            if end < 0:
                end = len(self.masked)
            self.subs.append(Sub(m.group(1), m.start(), ob + 1, end))
        for m in re.finditer(r"\bacl\s+([A-Za-z_][\w.]*)\s*(?:\+\w+\s*)*\{", self.masked):
            ob = m.end() - 1
            end = match_brace(self.masked, ob)
            body = self.text[ob + 1:end if end > 0 else len(self.text)]
            ents: List[Tuple[str, bool, int]] = []
            base_line = line_of(self.text, ob)
            for em in re.finditer(r'(!?)\s*"([^"]*)"\s*(?:/\s*(\d+))?\s*;', body):
                ent = em.group(2) + ("/" + em.group(3) if em.group(3) else "")
                ents.append((ent, em.group(1) == "!", base_line + body.count("\n", 0, em.start())))
            self.acls[m.group(1)] = ents
        for m in re.finditer(r"\bbackend\s+([A-Za-z_][\w.]*)\s*\{", self.masked):
            ob = m.end() - 1
            end = match_brace(self.masked, ob)
            body = self.text[ob + 1:end if end > 0 else len(self.text)]
            props: Dict[str, str] = {"_line": str(line_of(self.text, m.start()))}
            for pm in re.finditer(r"\.(\w+)\s*=\s*\"?([^\";{]*)\"?\s*;", body):
                props[pm.group(1)] = pm.group(2).strip()
            if re.search(r"\.probe\s*=", body):
                props["probe"] = "1"
            self.backends[m.group(1)] = props
        for m in re.finditer(r"\bprobe\s+([A-Za-z_][\w.]*)\s*\{", self.masked):
            self.probes.add(m.group(1))

    def sub(self, name: str) -> List[Sub]:
        return [s for s in self.subs if s.name == name]

    def body(self, s: Sub) -> str:
        return self.text[s.body_start:s.end]

    def sub_text(self, name: str) -> str:
        return "\n".join(self.body(s) for s in self.sub(name))

    def sub_at(self, pos: int) -> Optional[Sub]:
        for s in self.subs:
            if s.body_start <= pos <= s.end:
                return s
        return None

    def chain(self, pos: int) -> List[Tuple[str, int]]:
        """Enclosing block headers (e.g. 'if (req.method == "PURGE")') from sub body to pos.
        Returns (header, block_start_index)."""
        s = self.sub_at(pos)
        if s is None:
            return []
        stack: List[Tuple[str, int]] = []
        seg_start = s.body_start
        for i in range(s.body_start, pos):
            c = self.masked[i]
            if c == "{":
                hdr = self.text[seg_start:i].strip()
                stack.append((hdr, i + 1))
                seg_start = i + 1
            elif c == "}":
                if stack:
                    stack.pop()
                seg_start = i + 1
            elif c == ";":
                seg_start = i + 1
        return stack

    def is_conditional(self, pos: int) -> bool:
        return any(re.match(r"(\}?\s*)?(if|elsif|elseif|elif|else)\b", h)
                   for h, _ in self.chain(pos))

    def guard_text(self, pos: int) -> str:
        """Everything in the enclosing sub before pos (block headers + earlier statements)."""
        s = self.sub_at(pos)
        if s is None:
            return ""
        return self.text[s.body_start:pos]

    def acl_refs(self, text: str) -> List[Tuple[str, str]]:
        """(subject, acl) pairs for `subject ~ acl` where acl is a defined ACL."""
        out: List[Tuple[str, str]] = []
        for m in re.finditer(r"([\w.\-]+(?:\([^()]*(?:\([^()]*\))?[^()]*\))?)\s*!?~\s*([A-Za-z_][\w.]*)\b",
                             text):
            if m.group(2) in self.acls:
                out.append((m.group(1), m.group(2)))
        return out
