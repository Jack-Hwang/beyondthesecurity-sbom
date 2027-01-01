"""Fix-verify - the claim-driven remediation retest (round 75, the Snyk Remediation
Agent's verification stage and PR-Test convergence, clean-room, per the owner's fix-loop
directive): AFTER a fix has been applied locally and the tree re-scanned, the operator
hands this check three artifacts - the BEFORE record, the AFTER record, and the fix
CLAIMS (the advisory ids the patch claimed to fix, from our fixpr plan or any JSON
carrying them) - and every claim is classified against evidence rather than trusted:
fixed when the advisory was present in BEFORE and is absent from AFTER, still_vulnerable
when it is STILL present in AFTER (naming the package and version the after-record
carries), and no_evidence when the BEFORE record never contained the id so the claim
cannot be verified against this evidence (counted honestly, never silently dropped);
advisories present in AFTER but absent from BEFORE are regressions - new exposure the
upgrade itself introduced. The verdict is all_fixed only when every claim is fixed AND
no regression exists. Distinct from diff (generic threshold-scored change alerts) and
from fixpr (AC-1444, the PR manuscript): this is the claim-by-claim AUDIT of whether a
fix did what it said. Applying the fix and re-scanning stay the operator's commands -
the check reads two records and a claims file and mutates nothing.
AC: BSA-AC-1594.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple


def _ids_of(v: Dict[str, Any]) -> List[str]:
    out = [str(v.get("id") or "")]
    for a in v.get("aliases") or []:
        out.append(str(a))
    return [a for a in out if a]


def load_record(path: str) -> Optional[Dict[str, Any]]:
    """A record JSON object; None when missing, unreadable or not an object."""
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def load_claims(path: str) -> Optional[List[Dict[str, Any]]]:
    """Claims as a list of {id, ...} objects or a {"fixes": [ids]} shorthand; None when
    missing, unreadable or neither shape."""
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if isinstance(data, dict):
        fixes = data.get("fixes")
        if isinstance(fixes, list):
            return [{"id": str(x)} for x in fixes]
        return None
    if isinstance(data, list):
        # an empty list is a VALID no-claims input, not an error
        return [c for c in data if isinstance(c, dict)]
    return None


def _index(rec: Dict[str, Any]) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, int]]:
    """{id_or_alias: vuln} index and id->first-position for stable before/after checks."""
    idx: Dict[str, Dict[str, Any]] = {}
    for v in rec.get("vulns") or []:
        if isinstance(v, dict):
            for i in _ids_of(v):
                idx.setdefault(i, v)
    return idx, {}


def verify(before: Dict[str, Any], after: Dict[str, Any],
           claims: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Classify every fix claim against before/after evidence; find regressions."""
    before_idx, _ = _index(before)
    after_idx, _ = _index(after)
    rows: List[Dict[str, Any]] = []
    counts = {"fixed": 0, "still_vulnerable": 0, "no_evidence": 0}
    for c in claims:
        cid = str(c.get("id") or "").strip()
        row: Dict[str, Any] = {"id": cid,
                               "package": str(c.get("package") or ""),
                               "to_version": str(c.get("to_version") or "")}
        in_before = cid in before_idx
        in_after = cid in after_idx
        if not in_before:
            counts["no_evidence"] += 1
            row["class"] = "no_evidence"
            row["detail"] = "the BEFORE record never carried this advisory - nothing to verify against"
        elif in_after:
            counts["still_vulnerable"] += 1
            a = after_idx[cid]
            row["class"] = "still_vulnerable"
            row["detail"] = "still present after the fix (%s %s)" % (
                a.get("package"), a.get("version") or "version unknown")
        else:
            counts["fixed"] += 1
            row["class"] = "fixed"
            row["detail"] = "present in BEFORE, absent from AFTER"
        rows.append(row)
    regressions = []
    before_keys = set(before_idx)
    seen_first = set()
    for v in after.get("vulns") or []:
        if not isinstance(v, dict):
            continue
        ids = _ids_of(v)
        if not ids or any(i in before_keys for i in ids):
            continue
        key = ids[0]                     # one regression row per VULN, not per alias
        if key in seen_first:
            continue
        seen_first.add(key)
        regressions.append({"id": key, "package": str(v.get("package") or ""),
                            "version": str(v.get("version") or "")})
    regressions.sort(key=lambda r: r["id"])
    if not claims:
        verdict = "no_claims"
    elif counts["still_vulnerable"] == 0 and counts["no_evidence"] == 0 and not regressions \
            and counts["fixed"] == len(rows):
        verdict = "all_fixed"
    elif counts["still_vulnerable"] > 0 or regressions:
        verdict = "failed"
    else:
        verdict = "partial"
    return {"status": "measured", "claims_total": len(rows),
            "counts": counts, "per_claim": rows,
            "regressions": regressions, "regression_count": len(regressions),
            "verdict": verdict,
            "note": "이 검증은 두 기록과 청구 파일을 읽을 뿐이다 - 수정 적용과 재스캔은 운영자의 명령이고 "
                    "청구를 증거 없이 신뢰하지 않는다. diff(임계 점수 기반 일반 변화 감지)·fixpr(AC-1444 "
                    "PR 원고)와 달리 이 검증은 수정이 말한 것을 했는지의 청구별 감사다."}


def run(before_path: str, after_path: str, claims_path: str) -> Dict[str, Any]:
    """Load the three artifacts and verify; honest errors for unusable inputs."""
    before = load_record(before_path)
    if before is None:
        return {"status": "unmeasured", "reason": "BEFORE record %r missing, unreadable or not an object" % before_path}
    after = load_record(after_path)
    if after is None:
        return {"status": "unmeasured", "reason": "AFTER record %r missing, unreadable or not an object" % after_path}
    claims = load_claims(claims_path)
    if claims is None:
        return {"status": "unmeasured", "reason": "claims file %r missing, unreadable or neither a list nor {fixes: [...]}" % claims_path}
    return verify(before, after, claims)


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "unmeasured":
        return "# 수정 검증 (fix-verify)\n\n- 측정 불가: %s\n" % res["reason"]
    lines = ["# 수정 검증 (fix-verify) [O]", ""]
    lines += ["- 청구 %d건 → 고침 %d · 여전히 취약 %d · 증거 없음 %d · 회귀(신규 유입) %d" % (
        res["claims_total"], res["counts"]["fixed"], res["counts"]["still_vulnerable"],
        res["counts"]["no_evidence"], res["regression_count"])]
    lines += ["- 판정: **%s**" % res["verdict"]]
    if res["per_claim"]:
        lines += ["", "| 청구 | 분류 | 상세 |", "|---|---|---|"]
        lines += ["| %s | %s | %s |" % (r["id"], r["class"], r["detail"][:70])
                  for r in res["per_claim"][:20]]
        if len(res["per_claim"]) > 20:
            lines.append("- 외 %d건" % (len(res["per_claim"]) - 20))
    if res["regressions"]:
        lines += ["", "**회귀(수정이 새로 가져온 노출)**: %s" % ", ".join(
            "%s(%s %s)" % (r["id"], r["package"], r["version"] or "?")
            for r in res["regressions"][:10])]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "fix_verify.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "fix_verify.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
