"""Edit versions with undo/redo of PATCH edits, plus the five-kind preview classifier (OpenAI.zip corpus
round 4, ROA04 chatgpt-writing-code-blocks contract adopted 2026-11-30).

The corpus clean-room-rendered the Canvas follow-up editor from public docs (verify 20 tests / 18 behaviors
PASS). Adopted here for OUR patch lane with declared mappings:

* the version ledger: every edit records its source (create | user | patch | undo | redo) - only PATCH
  edits (the measured "AI edits" adapted: our approved patch applications) are undoable, and a DIRECT USER
  edit makes the earlier patch edits FINAL (clears undo/redo - the measured D-06 rule, a design decision
  the corpus itself declares);
* undo/redo are parallel stacks of (before, after, op) entries; a new patch edit clears the redo stack;
* the preview classifier is the measured five documented preview types - html | react | svg | mermaid |
  vega - with DECLARED LANGUAGE deciding first (html/htm, jsx/tsx/react, svg, mermaid/mmd, vega family)
  and generic languages (plaintext, js/ts, json, xml) falling back to content sniffing; anything else
  (python, java, sql, unknown) is None = no preview. This answers a real question our console has: is
  THIS generated block renderable, and as what;
* the network gate trio - "ok" | "needs_approval" | "refused_lockdown" - maps onto our existing HITL
  vocabulary (needs_approval -> an approval card, refused -> a policy refusal): a network-requiring block
  is ok when approved, needs_approval when not, and refused when the lockdown flag is set, where lockdown
  refusing network approval itself is the measured behavior we adopt via our policy engine's deny.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

PREVIEW_TYPES = ("html", "react", "svg", "mermaid", "vega")
SOURCES = ("create", "user", "patch", "undo", "redo")

_DECLARED = {
    "html": "html", "htm": "html",
    "jsx": "react", "tsx": "react", "react": "react",
    "svg": "svg",
    "mermaid": "mermaid", "mmd": "mermaid",
    "vega": "vega", "vega-lite": "vega", "vegalite": "vega",
}
_PLAIN = ("", "text", "plaintext", "txt")
_SNIFFABLE = _PLAIN + ("javascript", "js", "typescript", "ts", "json", "xml")

_MERMAID_KEYWORDS = ("graph", "flowchart", "sequencediagram", "classdiagram", "statediagram",
                     "statediagram-v2", "erdiagram", "gantt", "pie", "journey", "gitgraph",
                     "mindmap", "timeline")
_REACT_IMPORT = re.compile(r"""(from\s+['"]react['"])|(require\(\s*['"]react['"]\s*\))""")
_JSX_TAG = re.compile(r"<[A-Za-z][\w.]*[\s/>]")


# ---------------------------------------------------------------- the measured preview classifier
def _vega(code: str) -> bool:
    try:
        obj = json.loads(code)
    except ValueError:
        return False
    if not isinstance(obj, dict):
        return False
    schema = str(obj.get("$schema", "")).lower()
    return "vega" in schema or ("mark" in obj and ("encoding" in obj or "data" in obj))


def detect_preview(language: str, code: str) -> Optional[str]:
    """One of the five preview types or None = no preview. Declared language decides first; generic
    languages fall back to content sniffing."""
    lang = (language or "").strip().lower()
    if lang in _DECLARED:
        return _DECLARED[lang]
    if lang not in _SNIFFABLE:
        return None
    s = (code or "").lstrip()
    low = s.lower()
    if lang in _PLAIN + ("json",) and _vega(s):
        return "vega"
    if lang in _PLAIN + ("xml",) and (low.startswith("<svg") or (low.startswith("<?xml") and "<svg" in low)):
        return "svg"
    if lang in _PLAIN and (low.startswith("<!doctype html") or low.startswith("<html")):
        return "html"
    if lang in _PLAIN + ("javascript", "js", "typescript", "ts") and _REACT_IMPORT.search(s) and _JSX_TAG.search(s):
        return "react"
    if lang in _PLAIN and low:
        first = low.splitlines()[0].split()
        if first and first[0] in _MERMAID_KEYWORDS:
            return "mermaid"
    return None


def preview(block_kind: str, language: str, code: str, gate: str = "ok") -> Dict[str, Any]:
    """The measured preview() shape: {"type": kind|None, "status": gate} where status comes from the
    network gate trio ("ok" | "needs_approval" | "refused_lockdown")."""
    if block_kind != "code":
        return {"type": None, "status": "none"}
    kind = detect_preview(language, code)
    if kind is None:
        return {"type": None, "status": "none"}
    return {"type": kind, "status": gate}


# ---------------------------------------------------------------- the network gate trio (measured)
def network_gate(needs_network: bool, approved: bool = False, lockdown: bool = False) -> str:
    """'ok' | 'needs_approval' | 'refused_lockdown' - and in lockdown the approval path itself is
    disabled (the measured behavior: refusing network approval IS the lockdown)."""
    if not needs_network:
        return "ok"
    if lockdown:
        return "refused_lockdown"
    return "ok" if approved else "needs_approval"


# ---------------------------------------------------------------- the version ledger (measured D-06)
@dataclass
class Version:
    source: str          # create | user | patch | undo | redo
    text: str
    language: str = ""
    op: str = "direct"
    selection: Optional[Tuple[int, int]] = None


@dataclass
class EditDoc:
    """One editable document with versions, undo/redo of PATCH edits only, and honest records.
    The measured D-06 rule adopted: a DIRECT USER edit makes earlier patch edits final (clears both
    stacks); only patch edits enter the undo stack; a new patch edit clears the redo stack."""
    text: str = ""
    language: str = ""
    _undo: List[Tuple[str, str, str, str, str, Optional[Tuple[int, int]]]] = field(default_factory=list)
    _redo: List[Tuple[str, str, str, str, str, Optional[Tuple[int, int]]]] = field(default_factory=list)
    records: List[Dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.records:
            self.records.append({"source": "create", "op": "direct", "len": len(self.text)})

    def _record(self, source: str, op: str, selection: Optional[Tuple[int, int]] = None) -> Dict[str, Any]:
        row = {"source": source, "op": op, "len": len(self.text), "can_undo": bool(self._undo),
               "can_redo": bool(self._redo)}
        if selection is not None:
            row["selection"] = list(selection)
        self.records.append(row)
        return row

    def can_undo(self) -> bool:
        return bool(self._undo)

    def can_redo(self) -> bool:
        return bool(self._redo)

    def user_edit(self, text: str, language: Optional[str] = None) -> Dict[str, Any]:
        """Direct edit by the user (measured D-06): makes earlier patch edits final - clears undo/redo."""
        self.text = text
        if language is not None:
            self.language = language
        self._undo.clear()
        self._redo.clear()
        return self._record("user", "direct")

    def patch_edit(self, transformer: Callable[[str], str], selection: Optional[Tuple[int, int]] = None,
                   op: str = "patch", new_language: Optional[str] = None) -> Dict[str, Any]:
        """A patch edit of a selected range or the whole document (measured ai_edit shape): selection
        edits cannot change the language, a selection must lie inside the text, and the transformer must
        return text."""
        before_text, before_lang = self.text, self.language
        if selection is None:
            after = transformer(self.text)
        else:
            if new_language is not None:
                raise EditError("changing language needs a whole-document edit")
            start, end = selection
            if not (0 <= start < end <= len(self.text)):
                raise EditError("selection %s outside 0..%d" % (selection, len(self.text)))
            after = self.text[:start] + transformer(self.text[start:end]) + self.text[end:]
        if not isinstance(after, str):
            raise EditError("transformer must return text")
        self.text = after
        if new_language is not None:
            self.language = new_language
        self._undo.append((before_text, before_lang, self.text, self.language, op, selection))
        self._redo.clear()
        return self._record("patch", op, selection)

    def undo(self) -> Dict[str, Any]:
        if not self._undo:
            raise EditError("nothing to undo (only patch edits can be undone)")
        entry = self._undo.pop()
        self.text, self.language = entry[0], entry[1]
        self._redo.append(entry)
        return self._record("undo", entry[4], entry[5])

    def redo(self) -> Dict[str, Any]:
        if not self._redo:
            raise EditError("nothing to redo")
        entry = self._redo.pop()
        self.text, self.language = entry[2], entry[3]
        self._undo.append(entry)
        return self._record("redo", entry[4], entry[5])


class EditError(ValueError):
    pass
