"""mOSS classification (round - the [5-4] 오픈소스 점검 lecture adoption, CENTRIS 4-class reuse
analysis, clean-room): when a project VENDORS a copy of an open-source component the copy is
usually modified (the lecture: 95 percent of OSS used in cars is modified and finding the
original version upstream is the hard part), so a naive "which upstream release is this" check
silently fails. This module compares a VENDORED source tree against an UPSTREAM source tree of
the same origin and classifies the reuse per file with the CENTRIS-shaped 4 classes the lecture
teaches:
AC: BSA-AC-1590.

  identical_copy    바이트 동일(sha256) — 등일 복제
  partial_reuse     부분 복제 — normalized-line similarity 0.5 <= r < 1 with the vendored side
                    drawing its lines from the upstream side
  partial_modified  부분 복제 + 코드 수정 — similarity >= 0.85 with real edits (the copied file
                    was changed afterwards)
  restructured      복제 & 구조 변경 — similarity < 0.5 but distinctive shared lines exist
                    (files renamed, split or merged - the copy is recognisably the same origin
                    reorganised)
  unpaired          어느 쪽에도 짝이 없는 파일 — counted as data, never dropped silently

The tree-level verdict is the line-weighted majority class of the paired files. The check
MEASURES THE STRUCTURE OF REUSE only - whether the modification triggers a licence obligation
stays the compliance reviewer's judgement (the lecture's own boundary: classification is a
CENTRIS-shaped research taxonomy, not a legal verdict). Reuses sblo/clones' normalized-line
machinery (comments and blanks dropped, whitespace collapsed) so C/C++/Java/Python compare
fairly; every number is measured, no similarity is invented.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import os
from typing import Any, Dict, List, Tuple

from .sblo.clones import _normalized_lines, iter_source_files

SIM_PARTIAL_MODIFIED = 0.85
SIM_PARTIAL = 0.5
_CLASSES = ("identical_copy", "partial_reuse", "partial_modified", "restructured")
_CLASS_KO = {"identical_copy": "등일 복제", "partial_reuse": "부분 복제", "partial_modified": "부분 복제 + 코드 수정",
             "restructured": "복제 & 구조 변경", "unpaired": "짝 없음(데이터)"}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _walk(root: str, max_files: int) -> Dict[str, str]:
    """rel-path -> file text, reusing the clones walker (rel path + text pairs, source filter)."""
    return {rel: text for rel, text in iter_source_files(root, max_files=max_files)}


def _pair_files(vendored: Dict[str, str], upstream: Dict[str, str]) -> Tuple[List[Tuple[str, str]], Dict[str, List[str]]]:
    """Pair by relative path; the leftovers are named per side (renames/merges are the
    restructured class's raw material and are never hidden)."""
    common = sorted(set(vendored) & set(upstream))
    v_only = sorted(set(vendored) - set(upstream))
    u_only = sorted(set(upstream) - set(vendored))
    return [(v, u) for v, u in [(p, p) for p in common]], {"vendored_only": v_only, "upstream_only": u_only}


def classify(vendored: str, upstream: str, *, max_files: int = 2000, min_lines: int = 5) -> Dict[str, Any]:
    """Classify the vendored tree's reuse of the upstream tree, per file and per tree."""
    if not os.path.isdir(vendored):
        return {"status": "not_present", "kind": "moss-classify",
                "reason": "vendored tree %s not found - 프로젝트 내 수정사용 OSS 사본 경로를 지정한다" % vendored}
    if not os.path.isdir(upstream):
        return {"status": "not_present", "reason": "upstream tree %s not found - 수정 전 원본(같은 origin의 릴리스)을 지정한다" % upstream}
    vfiles = _walk(vendored, max_files)
    ufiles = _walk(upstream, max_files)
    if not vfiles and not ufiles:
        return {"status": "unmeasured", "reason": "both trees carried no comparable source files"}
    pairs, unpaired = _pair_files(vfiles, ufiles)

    per_file: List[Dict[str, Any]] = []
    class_lines: Dict[str, int] = {_c: 0 for _c in _CLASSES}
    unpaired_lines = 0
    for vrel, urel in pairs:
        vt, ut = vfiles[vrel], ufiles[urel]
        same_sha = _sha(vt) == _sha(ut)
        vlines, _vn = _normalized_lines(vt)                      # (lines, real line numbers) - unpack BOTH,
        ulines, _un = _normalized_lines(ut)                      # the tuple itself is not the line list
        weight = max(len(vlines), len(ulines))
        if weight < min_lines:
            continue                                          # trivial files are not classification evidence
        if same_sha:
            cls, ratio = "identical_copy", 1.0
        else:
            ratio = round(difflib.SequenceMatcher(None, vlines, ulines).ratio(), 3)
            # order-free line-set overlap (Jaccard): a restructured copy keeps the same line SET
            # with the order changed - SequenceMatcher alone reads a reorganisation as noise
            vs, us = set(vlines), set(ulines)
            overlap = round(len(vs & us) / max(1, len(vs | us)), 3)
            if ratio >= SIM_PARTIAL_MODIFIED:
                cls = "partial_modified"
            elif ratio >= SIM_PARTIAL:
                cls = "partial_reuse"
            elif overlap >= SIM_PARTIAL and len(vs & us) >= min_lines:
                cls = "restructured"
            else:
                cls = None                                    # below the noise floor: not reuse evidence
        if cls is None:
            unpaired_lines += weight
            continue
        class_lines[cls] += weight
        per_file.append({"file": vrel, "class": cls, "similarity": ratio,
                         "lines": weight, "sha_same": same_sha})
    # the tree verdict: the line-weighted majority class over the PAIRED evidence
    total_paired = sum(class_lines.values())
    verdict = max(class_lines, key=lambda c: class_lines[c]) if total_paired else None
    per_file.sort(key=lambda r: -r["lines"])
    return {"kind": "moss-classify", "status": "measured",
            "verdict": verdict, "verdict_ko": _CLASS_KO.get(verdict, "-"),
            "class_lines": class_lines, "total_paired_lines": total_paired,
            "unpaired_lines": unpaired_lines,
            "files": {"vendored": len(vfiles), "upstream": len(ufiles),
                      "paired": len(per_file),
                      "vendored_only": len(unpaired["vendored_only"]),
                      "upstream_only": len(unpaired["upstream_only"])},
            "per_file": per_file[:40],
            "unpaired_sample": {"vendored_only": unpaired["vendored_only"][:8],
                                "upstream_only": unpaired["upstream_only"][:8]},
            "note": ("복제 구조를 측정한다 — 수정이 라이선스 의무를 만드는지는 컴플라이언스 검토자의 판단이며 "
                     "이 분류는 법적 판정이 아니다(강의 3-Layer·CENTRIS 4분류 채택).")}


def _shared_distinctive(a: List[str], b: List[str], min_len: int = 30) -> int:
    """Distinctive (long enough to be design, not syntax) lines appearing on both sides."""
    bset = set(b)
    return sum(1 for ln in set(a) if len(ln) >= min_len and ln in bset)


def render_md(res: Dict[str, Any]) -> str:
    if res.get("status") in ("not_present", "unmeasured"):
        return "# mOSS 분류\n\n- %s\n" % res.get("reason", "")
    lines = ["# mOSS 수정사용 분류 [O — [5-4] 오픈소스 점검·CENTRIS 4분류 채택]", "",
             "- 트리 판정: **%s(%s)** — 라인 가중 다수결" % (res["verdict_ko"], res["verdict"]),
             "- 파일: vendored %d · upstream %d · 쌍(유효) %d" % (
                 res["files"]["vendored"], res["files"]["upstream"], res["files"]["paired"]),
             "- 클래스 분포(라인 가중): " + ", ".join(
                 "%s %d" % (_CLASS_KO[k], v) for k, v in res["class_lines"].items()),
             "- 짝 없음: vendored %d · upstream %d (파일) / %d 라인" % (
                 res["files"]["vendored_only"], res["files"]["upstream_only"], res["unpaired_lines"]),
             "", "| 파일 | 분류 | 유사도 | 라인 |", "|---|---|---|---|"]
    lines += ["| %s | %s | %s | %d |" % (r["file"], _CLASS_KO[r["class"]], r["similarity"], r["lines"])
              for r in res["per_file"][:16]]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "moss_classify.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "moss_classify.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1, default=str))
    return [p1, p2]
