"""Package name risk analysis (round 21 - Socket's dependency-confusion and typosquat
signals, clean-room): component names are compared against a user-supplied corpus of
well-known public package names per ecosystem. Two defence rules are measured - a
typosquat flag when a component name sits within an edit distance of 2 of a same-ecosystem
corpus name without being that name, and a cross-ecosystem flag when a component name
exactly matches a corpus name from a different ecosystem (the dependency-confusion shape).
The corpus file is the operator's, provided as a path - with no corpus the analysis
reports unmeasured rather than a clean bill, and the tool looks up nothing online.
AC: BSA-AC-1536.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple

_MAX_DISTANCE = 2


def levenshtein(a: str, b: str) -> int:
    """Classic edit distance (insert, delete, substitute), O(len(a)*len(b))."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def load_corpus(path: str) -> Optional[Dict[str, List[str]]]:
    """The operator's corpus: {"npm": ["lodash", ...], "pypi": [...]}. None when unreadable."""
    try:
        data = json.loads(open(path, encoding="utf-8").read())
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    return {k: [n for n in (v if isinstance(v, list) else []) if isinstance(n, str)]
            for k, v in data.items()}


def _purl_ecosystem(purl: str) -> Optional[str]:
    if purl and purl.startswith("pkg:"):
        return purl[4:].split("/", 1)[0].lower() or None
    return None


def analyse(doc: Dict[str, Any], corpus: Dict[str, List[str]]) -> Dict[str, Any]:
    """Flag typosquat and cross-ecosystem name risks for an SBOM/record document."""
    comps = doc.get("components") or doc.get("packages") or []
    findings: List[Dict[str, Any]] = []
    checked = 0
    corpus_by_eco = {eco: set(names) for eco, names in corpus.items()}
    for c in comps:
        if not isinstance(c, dict):
            continue
        name = c.get("name")
        if not name or not isinstance(name, str):
            continue
        checked += 1
        eco = _purl_ecosystem(c.get("purl") or "")
        others = [e for e in corpus_by_eco if e != eco and name in corpus_by_eco[e]]
        if others:
            findings.append({"component": name, "kind": "cross_ecosystem",
                             "detail": "name matches well-known %s package(s): %s" % (
                                 ", ".join(sorted(others)), name)})
        if eco and eco in corpus_by_eco:
            close = [(n, levenshtein(name, n)) for n in corpus_by_eco[eco]
                     if n != name and levenshtein(name, n) <= _MAX_DISTANCE]
            if close:
                close.sort(key=lambda t: (t[1], t[0]))
                findings.append({"component": name, "kind": "typosquat",
                                 "detail": "within edit distance %d of %s" % (
                                     close[0][1], ", ".join("%s(%d)" % (n, d) for n, d in close[:3]))})
    return {"component_count": checked, "finding_count": len(findings), "findings": findings,
            "corpus_ecosystems": {eco: len(names) for eco, names in corpus.items()},
            "note": "편집거리와 동명 매칭은 통계적·사전 기반 신호다 - 적중은 잠재적 리스크지 확정이 아니며 "
                    "사람이 확인해야 한다. 코퍼스는 운영자가 제공하고 이 도구는 온라인 조회를 하지 않는다."}


def analyse_file(path: str, corpus_path: str) -> Dict[str, Any]:
    corpus = load_corpus(corpus_path)
    if corpus is None:
        return {"status": "unmeasured",
                "reason": "corpus file %r missing or unreadable - no clean bill is issued" % corpus_path,
                "note": "코퍼스 없이는 측정할 수 없다 - 깨끗하다고 보고하지 않는다."}
    doc = json.loads(open(path, encoding="utf-8").read())
    res = analyse(doc, corpus)
    res["status"] = "measured"
    return res


def render_md(res: Dict[str, Any]) -> str:
    if res.get("status") == "unmeasured":
        return "# 패키지명 리스크 분석\n\n- 측정 불가: %s\n\n%s\n" % (res["reason"], res["note"])
    lines = ["# 패키지명 리스크 분석 [O]", ""]
    lines += ["- 컴포넌트 %d개 · 적중 %d건 (코퍼스: %s)" % (
        res["component_count"], res["finding_count"],
        ", ".join("%s %d개" % (e, n) for e, n in res["corpus_ecosystems"].items()))]
    if res["findings"]:
        lines += ["", "| 컴포넌트 | 종류 | 근거 |", "|---|---|---|"]
        lines += ["| %s | %s | %s |" % (f["component"], f["kind"], f["detail"])
                  for f in res["findings"][:20]]
        if len(res["findings"]) > 20:
            lines.append("- 외 %d건 (name_risk.json)" % (len(res["findings"]) - 20))
    else:
        lines += ["", "- 적중 없음 [O]"]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "name_risk.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "name_risk.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
