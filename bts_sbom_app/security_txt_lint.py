"""security.txt lint (round 50 - RFC 9116 validation of a FOREIGN security.txt, clean-room:
the existing lanes GENERATE and SERVE the file per AC-1242/1246, this direction VALIDATES
one): the file is parsed field by field (Field: value lines, # comments, per RFC 9116) and
linted - Contact present at least once, Expires present exactly once with an ISO date whose
expiry is measured against today (expired carries the days past), duplicates of single-instance
fields named, unknown extension fields reported as data with their names (RFC permits them),
and a Signature field noted when present. Field names are case-insensitive per the RFC.
The lint validates only - deploying a compliant security.txt stays the operator's job, and
the report states this validates the file as given without checking that it is reachable
at its well-known URL. A missing file is not_present; an unreadable file one clean error.
AC: BSA-AC-1565.
"""
from __future__ import annotations

import datetime
import json
import os
from typing import Any, Dict, List, Optional

_KNOWN = {"contact", "expires", "preferred-languages", "canonical", "policy", "csaf",
          "hiring", "encryption", "acknowledgments", "signature"}
_SINGLE_INSTANCE = {"expires"}


def parse_file(path: str) -> Optional[Dict[str, Any]]:
    """{field(lower): [values]} from a security.txt; None when unreadable."""
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except (OSError, ValueError):
        return None
    fields: Dict[str, List[str]] = {}
    order: List[str] = []
    for i, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            fields.setdefault("(malformed line %d)" % i, []).append(line)
            continue
        name, _, value = line.partition(":")
        fname = name.strip().lower()
        fields.setdefault(fname, []).append(value.strip())
        if fname not in order:
            order.append(fname)
    return {"fields": fields, "order": order}


def lint(doc: Dict[str, Any], today: Optional[datetime.date] = None) -> Dict[str, Any]:
    """RFC 9116 structural lint of a parsed security.txt."""
    today = today or datetime.date.today()
    fields = doc["fields"]
    problems: List[Dict[str, str]] = []
    contacts = fields.get("contact", [])
    expires_list = fields.get("expires", [])
    if not contacts:
        problems.append({"field": "contact", "problem": "required Contact field missing"})
    if not expires_list:
        problems.append({"field": "expires", "problem": "required Expires field missing"})
    elif len(expires_list) > 1:
        problems.append({"field": "expires", "problem": "%d Expires fields - RFC allows 1" % len(expires_list)})
    days_past = None
    if expires_list:
        try:
            exp = datetime.date.fromisoformat(expires_list[0].strip()[:10])
            if exp < today:
                days_past = (today - exp).days
                problems.append({"field": "expires", "problem": "expired %d day(s) ago (%s)" % (days_past, exp.isoformat())})
        except ValueError:
            problems.append({"field": "expires", "problem": "not an ISO date: %r" % expires_list[0]})
    unknown = [f for f in fields if f not in _KNOWN and not f.startswith("(malformed")]
    malformed = {k: v for k, v in fields.items() if k.startswith("(malformed")}
    for name in malformed:
        problems.append({"field": "syntax", "problem": "%s: no 'Field: value' shape" % name})
    return {"verdict": "linted", "fields_present": doc["order"],
            "contact_count": len(contacts), "expires": expires_list[0] if expires_list else None,
            "days_past_expiry": days_past,
            "unknown_fields": sorted(unknown),
            "signature_present": "signature" in fields,
            "problems": problems,
            "ok": not problems and bool(contacts) and len(expires_list) == 1,
            "note": "이 린트는 주어진 파일만 검증한다 - well-known URL에서 도달 가능한지는 확인하지 "
                    "않고 배포는 운영자의 몫이다. 확장 필드는 RFC가 허용하므로 문제가 아니라 데이터다."}


def lint_file(path: str) -> Dict[str, Any]:
    if not os.path.isfile(path):
        return {"status": "not_present", "reason": "security.txt %r does not exist" % path}
    doc = parse_file(path)
    if doc is None:
        return {"status": "access_failure", "reason": "file unreadable - one clean error"}
    res = lint(doc)
    res["status"] = "measured"
    res["file"] = os.path.basename(path)
    return res


def render_md(res: Dict[str, Any]) -> str:
    if res.get("status") in ("not_present", "access_failure"):
        return "# security.txt 린트\n\n- %s: %s\n" % (res.get("status"), res.get("reason"))
    lines = ["# security.txt 린트 [O]", ""]
    lines += ["- %s: 판정 **%s**" % (res.get("file", "(file)"), "ok" if res["ok"] else "문제 있음")]
    lines.append("- Contact %d건 · Expires %s" % (res["contact_count"], res["expires"] or "(없음)"))
    if res["days_past_expiry"] is not None:
        lines.append("- 만료 경과: %d일" % res["days_past_expiry"])
    if res["unknown_fields"]:
        lines.append("- 확장 필드(RFC 허용): %s" % ", ".join(res["unknown_fields"]))
    if res["signature_present"]:
        lines.append("- Signature 필드 존재 (검증은 이 린트의 범위 밖)")
    if res["problems"]:
        lines += ["", "| 필드 | 문제 |", "|---|---|"]
        lines += ["| %s | %s |" % (p["field"], p["problem"]) for p in res["problems"]]
    else:
        lines.append("- 문제 없음 [O]")
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "security_txt_lint.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "security_txt_lint.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
