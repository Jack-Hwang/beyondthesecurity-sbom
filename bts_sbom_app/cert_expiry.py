"""The certificate expiry scanner (round 12 - Trivy's crypto-asset view, Snyk lacks it):
every PEM-encoded certificate in a tree is decoded with the stdlib SSL stack and graded on
the tool's OWN clock - expired, expiring within N days, or valid - with the notAfter date and
subject as evidence. Certificates that cannot be decoded are counted as undecodable, never
silently skipped; the report states that the clock is the local clock and that this measures
certificates ON DISK, not live endpoints. A private key found alongside is not parsed - keys
belong to the existing secret scanner; this lane is certificates only.
AC: BSA-AC-1523.
"""
from __future__ import annotations

import datetime
import json
import os
import ssl
from typing import Any, Dict, List, Optional

_CERT_EXTS = (".pem", ".crt", ".cer")
_SKIP_DIRS = {".git", "node_modules", "__pycache__"}
_BEGIN = "-----BEGIN CERTIFICATE-----"

GRADE_ORDER = {"expired": 0, "expiring": 1, "valid": 2, "undecodable": 3}


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _decode_cert(path: str) -> Dict[str, Any]:
    """stdlib SSL decode of a PEM file - returns {notAfter, notBefore, subject} or raises."""
    d = ssl._ssl._test_decode_cert(path)                          # noqa: SLF001 - the only stdlib PEM decoder
    return {"notAfter": str(d.get("notAfter") or ""),
            "notBefore": str(d.get("notBefore") or ""),
            "subject": ", ".join("%s=%s" % (k, v) for part in (d.get("subject") or [])
                                 for k, v in part) or ""}


def _parse_notafter(s: str) -> Optional[datetime.datetime]:
    for fmt in ("%b %d %H:%M:%S %Y GMT", "%b %d %H:%M:%S %Y %Z", "%Y-%m-%d"):
        try:
            return datetime.datetime.strptime(s, fmt)
        except ValueError:
            continue
    return None


def scan(root: str, *, expiring_days: int = 30, max_files: int = 2000,
         today: Optional[datetime.datetime] = None) -> Dict[str, Any]:
    """Grade every certificate on disk: expired / expiring / valid / undecodable - local clock."""
    now = today or datetime.datetime.now(datetime.timezone.utc)
    rows: List[Dict[str, Any]] = []
    files_scanned = 0
    n = 0
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in _SKIP_DIRS)
        for fn in sorted(fns):
            if not fn.lower().endswith(_CERT_EXTS):
                continue
            n += 1
            if n > max_files:
                break
            path = os.path.join(dp, fn)
            files_scanned += 1
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    head = fh.read(65536)
                if _BEGIN not in head:
                    rows.append({"path": rel, "grade": "undecodable",
                                 "reason": "cert extension but no PEM CERTIFICATE block (DER or junk)"})
                    continue
                d = _decode_cert(path)
            except (OSError, ssl.SSLError, ValueError):
                rows.append({"path": rel, "grade": "undecodable", "reason": "not a readable PEM certificate"})
                continue
            na = _parse_notafter(d.get("notAfter") or "")
            if na is None:
                rows.append({"path": rel, "grade": "undecodable",
                             "reason": "notAfter unparsable: %s" % d.get("notAfter")})
                continue
            na = na.replace(tzinfo=datetime.timezone.utc)
            if na <= now:
                grade, detail = "expired", "만료: %s" % d["notAfter"]
            elif (na - now).days <= expiring_days:
                grade, detail = "expiring", "%d일 이내 만료: %s" % ((na - now).days, d["notAfter"])
            else:
                grade, detail = "valid", "유효: %s까지" % d["notAfter"]
            rows.append({"path": rel, "grade": grade, "subject": d.get("subject", ""),
                         "notAfter": d.get("notAfter"), "detail": detail})
        if n > max_files:
            break
    order = {g: i for g, i in GRADE_ORDER.items()}
    rows.sort(key=lambda r: (order.get(r["grade"], 9), r["path"]))
    counts: Dict[str, int] = {}
    for r in rows:
        counts[r["grade"]] = counts.get(r["grade"], 0) + 1
    return {"root": root, "certs_found": n, "files_scanned": files_scanned,
            "rows": rows, "counts": counts, "expiring_days": expiring_days,
            "clock": "이 도구의 로컬 시계 기준 — 디스크의 인증서만 측정, 라이브 엔드포인트는 대상 아님",
            "measured": n > 0 or files_scanned > 0}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 인증서 만료 스캔 [O]", ""]
    if not res.get("measured"):
        lines.append("- 이 트리에서 인증서 파일(.pem/.crt/.cer)이 관찰되지 않았다 — 표면 부재 관찰, 0건.")
        return "\n".join(lines) + "\n"
    c = res["counts"]
    lines.append("- 인증서 %d개 · expired %d · expiring(≤%d일) %d · valid %d · undecodable %d" % (
        len(res["rows"]), c.get("expired", 0), res["expiring_days"], c.get("expiring", 0),
        c.get("valid", 0), c.get("undecodable", 0)))
    lines.append("- " + res.get("clock", ""))
    bad = [r for r in res["rows"] if r["grade"] in ("expired", "expiring", "undecodable")]
    if bad:
        lines += ["", "| 등급 | 파일 | 상세 | subject |", "|---|---|---|---|"]
        lines += ["| %s | %s | %s | %s |" % (r["grade"], r["path"], str(r.get("detail") or r.get("reason", ""))[:60],
                                             str(r.get("subject") or "")[:50]) for r in bad[:20]]
        if len(bad) > 20:
            lines.append("- 외 %d건 (cert_expiry.json)" % (len(bad) - 20))
    lines += ["", "디스크의 인증서만 측정한다 — 라이브 엔드포인트의 TLS 만료는 이 레인의 대상이 아니다."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "cert_expiry.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "cert_expiry.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
