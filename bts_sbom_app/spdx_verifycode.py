"""SPDX verification code validation (round 63 - the integrity check over the SPDX 2.x
verification-code algorithm, clean-room): an imported SPDX document's packages each declare
a packageVerificationCode computed per the SPDX algorithm - take the SPDXRef identifiers the
packageVerificationCodeOutputFiles name (or, when the list is absent, every file entry with a
SHA-1 checksum in the document), strip the SPDXRef- prefix from each identifier, sort the
strings lexicographically, concatenate them and SHA-1 the result - and the tool recomputes
that code from the document's own file entries and compares it with the declared value.
match proves the file listing is self-consistent as declared; mismatch names both codes;
a package declaring no code is no_code data; a package whose file list yields nothing
computable is uncomputable; a document with no packages is an empty document stated as
data. The validation checks INTERNAL self-consistency only - it says nothing about whether
the file entries describe the real software. Read-only.
AC: BSA-AC-1581.
"""
from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Dict, List, Optional

_PREFIX = "SPDXRef-"


def _sha1(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()


def _file_ids(doc: Dict[str, Any]) -> Dict[str, str]:
    """{SPDXID: sha1} for every file entry carrying a SHA-1 checksum."""
    out: Dict[str, str] = {}
    for f in doc.get("files") or []:
        if not isinstance(f, dict):
            continue
        fid = str(f.get("SPDXID") or f.get("spdxId") or "")
        if not fid:
            continue
        for chk in f.get("checksums") or []:
            if isinstance(chk, dict) and str(chk.get("algorithm")).upper().replace("-", "") == "SHA1":
                val = str(chk.get("checksumValue") or "").lower()
                if len(val) == 40 and all(ch in "0123456789abcdef" for ch in val):
                    out[fid] = val
    return out


def compute_code(ids: List[str]) -> Optional[str]:
    """SPDX algorithm: strip SPDXRef- prefixes, sort lexicographically, concatenate, sha1."""
    stripped = sorted(i[len(_PREFIX):] if i.startswith(_PREFIX) else i for i in ids)
    if not stripped:
        return None
    return _sha1("".join(stripped))


def analyse(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Recompute and compare every package's declared verification code."""
    packages = doc.get("packages") or []
    if not packages:
        return {"status": "empty_document",
                "reason": "the document declares no packages - nothing to verify"}
    codes = _file_ids(doc)
    results: List[Dict[str, Any]] = []
    counts: Dict[str, int] = {"match": 0, "mismatch": 0, "no_code": 0, "uncomputable": 0}
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name") or "?")
        pvc = pkg.get("packageVerificationCode") or {}
        declared = str(pvc.get("packageVerificationCodeValue") or "").strip()
        out_files = [str(f) for f in (pvc.get("packageVerificationCodeOutputFiles") or [])]
        if not declared:
            counts["no_code"] += 1
            results.append({"package": name, "declared": "", "computed": "", "cls": "no_code"})
            continue
        ids = out_files or sorted(codes.keys())
        computable = [i for i in ids if i in codes] if out_files else ids
        if not computable:
            counts["uncomputable"] += 1
            results.append({"package": name, "declared": declared, "computed": "",
                            "cls": "uncomputable"})
            continue
        computed = compute_code(computable)
        if computed == declared.lower():
            counts["match"] += 1
            results.append({"package": name, "declared": declared, "computed": computed,
                            "cls": "match"})
        else:
            counts["mismatch"] += 1
            results.append({"package": name, "declared": declared, "computed": computed,
                            "cls": "mismatch"})
    return {"status": "measured", "package_count": len(packages), "file_count": len(codes),
            "counts": counts, "results": results,
            "note": "검증 코드는 문서 내부의 파일 나열과 선언의 자기일치만 확인한다 - 파일 항목이 실제 "
                    "소프트웨어를 설명하는지는 별개 문제다. no_code는 데이터고 uncomputable은 계산 근거 "
                    "부재다 - 둘 다 정합으로 위장하지 않는다."}


def load_spdx(path: str) -> Optional[Dict[str, Any]]:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "empty_document":
        return "# SPDX 검증 코드\n\n- %s\n" % res["reason"]
    c = res["counts"]
    lines = ["# SPDX 검증 코드 [O]", ""]
    lines += ["- 패키지 %d개 · sha1 파일 %d개 → match %d · **mismatch %d** · no_code %d · uncomputable %d" % (
        res["package_count"], res["file_count"], c["match"], c["mismatch"],
        c["no_code"], c["uncomputable"])]
    bad = [r for r in res["results"] if r["cls"] in ("mismatch", "uncomputable")]
    if bad:
        lines += ["", "| 패키지 | 선언 | 재계산 | 분류 |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (r["package"], r["declared"] or "-", r["computed"] or "-", r["cls"])
                  for r in bad[:20]]
    if c["no_code"]:
        lines.append("- 선언 코드 없는 패키지 %d개 (데이터)" % c["no_code"])
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "spdx_verifycode.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "spdx_verifycode.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
