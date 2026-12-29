"""SPDX licence expression evaluation (round 25 - the branch-wise expression handling
FOSSA/Mend perform, layered on the existing licence matrix): components whose licence is
a compound SPDX expression are parsed with a clean-room recursive-descent grammar
(atoms with optional WITH exceptions, AND, OR, parentheses - precedence respected) and
every atom is judged through the existing rule table of license_matrix. Combining rules:
OR picks the best branch verdict (the operator may choose a compatible alternative),
AND takes the worst branch verdict (all branches bind simultaneously, and one UNKNOWN
atom makes the whole expression UNKNOWN - what cannot be proven is not asserted), WITH
attaches the exception id as a note, and an expression that cannot be parsed reports
UNKNOWN/unparsable rather than a guessed verdict.
AC: BSA-AC-1540.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from .license_matrix import _component_into_project

_RANK = {"OK": 3, "REVIEW": 2, "CONFLICT": 1, "UNKNOWN": 0}
_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9._\-]+)")


class _Parser:
    """Recursive descent over: expr = and_expr (OR and_expr)*; and_expr = atom (AND atom)*;
    atom = '(' expr ')' | ID (WITH ID)?."""

    def __init__(self, text: str):
        self.tokens: List[str] = []
        pos = 0
        while pos < len(text):
            m = _TOKEN.match(text, pos)
            if not m:
                if text[pos:].strip() == "":
                    break
                raise ValueError("unparsable at %r" % text[pos:pos + 12])
            self.tokens.append(m.group(1))
            pos = m.end()
        self.i = 0

    def peek(self) -> Optional[str]:
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def take(self) -> str:
        t = self.tokens[self.i]
        self.i += 1
        return t

    def parse(self) -> Any:
        node = self.and_expr()
        while self.peek() == "OR":
            self.take()
            node = ("or", node, self.and_expr())
        return node

    def and_expr(self) -> Any:
        node = self.atom()
        while self.peek() == "AND":
            self.take()
            node = ("and", node, self.atom())
        return node

    def atom(self) -> Any:
        if self.peek() == "(":
            self.take()
            node = self.parse()
            if self.peek() != ")":
                raise ValueError("missing closing paren")
            self.take()
            return node
        if self.peek() is None:
            raise ValueError("expression ends before an atom")
        t = self.take()
        if not re.match(r"^[A-Za-z0-9._\-]+$", t) or t in ("AND", "OR"):
            raise ValueError("bad atom %r" % t)
        if self.peek() == "WITH":
            self.take()
            exc = self.take()
            return ("with", t, exc)
        return ("atom", t)


def parse_expression(text: str) -> Optional[Any]:
    """AST of an SPDX expression, or None when it cannot be parsed (never guessed)."""
    try:
        p = _Parser(text.strip())
        node = p.parse()
        if p.i != len(p.tokens):
            return None
        return node
    except ValueError:
        return None


def atoms_of(node: Any) -> List[Tuple[str, Optional[str]]]:
    """Leaf (licence, exception) pairs in order."""
    if node[0] == "atom":
        return [(node[1], None)]
    if node[0] == "with":
        return [(node[1], node[2])]
    return atoms_of(node[1]) + atoms_of(node[2])


def _combine(kind: str, a: Tuple[str, str], b: Tuple[str, str]) -> Tuple[str, str]:
    if kind == "or":                                   # the operator picks one alternative
        pick = max((a, b), key=lambda v: _RANK[v[0]])
        return pick[0], "OR: best branch %s" % (pick[1] if pick[1] else pick[0])
    if _RANK[a[0]] == 0 or _RANK[b[0]] == 0:           # AND: one unprovable atom poisons all
        return "UNKNOWN", "AND: branch %s - what cannot be proven is not asserted" % (
            a[0] if _RANK[a[0]] == 0 else b[0])
    worst = min((a, b), key=lambda v: _RANK[v[0]])
    return worst[0], "AND: worst branch %s" % (worst[1] if worst[1] else worst[0])


def evaluate(node: Any, project_lic: str, distribution: str) -> Tuple[str, str]:
    """(verdict, rule) for an expression AST against the project licence."""
    if node[0] == "atom":
        return _component_into_project(node[1], project_lic, distribution)
    if node[0] == "with":
        v, rule = _component_into_project(node[1], project_lic, distribution)
        return v, rule + " (WITH exception %s noted)" % node[2]
    left = evaluate(node[1], project_lic, distribution)
    right = evaluate(node[2], project_lic, distribution)
    return _combine(node[0], left, right)


def analyse_record(rec: Dict[str, Any], distribution: str = "binary") -> Dict[str, Any]:
    """Evaluate every compound licence expression in a record through the rule table."""
    project_lic = str(rec.get("license") or rec.get("licence") or "UNKNOWN")
    rows: List[Dict[str, Any]] = []
    counts = {"OK": 0, "REVIEW": 0, "CONFLICT": 0, "UNKNOWN": 0}
    unparsed = 0
    for c in rec.get("components") or []:
        if not isinstance(c, dict):
            continue
        lic = c.get("license") or c.get("licence")
        if isinstance(lic, dict):
            lic = lic.get("id") or ""
        lic = str(lic or "").strip()
        if not lic or not re.search(r"\bOR\b|\bAND\b|\bWITH\b|[()]", lic):
            continue                                    # atomic licences belong to the matrix lane
        ast = parse_expression(lic)
        if ast is None:
            unparsed += 1
            counts["UNKNOWN"] += 1
            rows.append({"component": c.get("name"), "expression": lic,
                         "verdict": "UNKNOWN", "rule": "unparsable expression - never guessed",
                         "atoms": []})
            continue
        verdict, rule = evaluate(ast, project_lic, distribution)
        counts[verdict] += 1
        rows.append({"component": c.get("name"), "expression": lic, "verdict": verdict,
                     "rule": rule, "atoms": ["%s%s" % (a, " WITH " + e if e else "")
                                             for a, e in atoms_of(ast)]})
    return {"project": rec.get("name", ""), "project_licence": project_lic,
            "distribution": distribution, "component_count": len(rows),
            "counts": counts, "unparsed": unparsed, "rows": rows,
            "note": "OR는 연산자가 호환 대안을 선택할 수 있어 최선 분기를, AND는 전 분기가 동시 "
                    "구속이므로 최악 분기를 따른다 - 원자 하나라도 UNKNOWN이면 전체 UNKNOWN이다. "
                    "판정은 기존 규칙표의 소비이지 법적 조언이 아니다."}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 라이선스 식 분기 평가 [O]", ""]
    lines += ["- %s: 복합식 컴포넌트 %d개 · OK %d · REVIEW %d · CONFLICT %d · UNKNOWN %d (파싱실패 %d)" % (
        res["project"] or "(project)", res["component_count"], res["counts"]["OK"],
        res["counts"]["REVIEW"], res["counts"]["CONFLICT"], res["counts"]["UNKNOWN"],
        res["unparsed"])]
    lines.append("- 프로젝트 라이선스 %s · 배포 %s" % (res["project_licence"], res["distribution"]))
    if res["rows"]:
        lines += ["", "| 컴포넌트 | 식 | 판정 | 근거 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (r["component"], r["expression"], r["verdict"], r["rule"])
                  for r in res["rows"][:20]]
        if len(res["rows"]) > 20:
            lines.append("- 외 %d건 (licence_expr.json)" % (len(res["rows"]) - 20))
    else:
        lines.append("- 복합식 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "licence_expr.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "licence_expr.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
