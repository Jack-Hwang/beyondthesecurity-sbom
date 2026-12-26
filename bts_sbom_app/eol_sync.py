"""The EOL feed (round 8 - the freshness commercial tools sell): endoflife.date's public API
is fetched for the named products and mapped into THIS tool's EOL-ledger contract -
``state`` of eol / scheduled / supported with the measured dates - exactly the shape
``rewrite_candidates`` already consumes, so a synced feed turns the EOL reason on without
touching that classifier. The fetch is opt-in network behind the shared SSRF guard, one
attempt per product, every failure recorded as a per-product error instead of an invented
verdict, and the ledger file carries its source and fetch date so staleness is visible.
AC: BSA-AC-1457.
"""
from __future__ import annotations

import datetime
import json
import os
from typing import Any, Dict, List, Optional, Tuple

from . import net
from .resilience import PARTIAL_RESULT, SUCCESS

_BASE = "https://endoflife.date/api"


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def fetch_product(product: str) -> Tuple[Optional[List[Dict[str, Any]]], str]:
    try:
        oc = net.fetch_json("%s/%s.json" % (_BASE, product))
    except Exception as exc:                                          # noqa: BLE001 - a refused/blocked fetch is a recorded outcome
        return None, "fetch_refused: %s" % str(exc)[:80]
    if oc.state not in (SUCCESS, PARTIAL_RESULT):
        return None, oc.reason or "fetch_failed"
    if not isinstance(oc.data, list):
        return None, "not_a_product_feed"
    return oc.data, ("truncated" if oc.state == PARTIAL_RESULT else "")


def _state(eol: Any, today: datetime.date) -> Tuple[str, str]:
    """(state, date) from the feed's eol field: a date string, a boolean, or absent - measured only."""
    if isinstance(eol, str) and len(eol) >= 8:
        try:
            d = datetime.date.fromisoformat(eol[:10])
            return ("eol", eol[:10]) if d <= today else ("scheduled", eol[:10])
        except ValueError:
            pass
    if eol is True:
        return "eol", ""
    return "supported", ""


def to_ledger(product: str, rows: List[Dict[str, Any]], *, today: datetime.date) -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    for r in rows[:12]:                                              # the newest 12 cycles are the operating set
        cycle = str(r.get("cycle") or "")
        state, date = _state(r.get("eol"), today)
        entries.append({"package": "%s %s" % (product, cycle), "product": product, "cycle": cycle,
                        "state": state, "eol_date": date,
                        "latest": str(r.get("latest") or ""),
                        "source": "endoflife.date", "as_of": today.isoformat()})
    return entries


def sync(products: List[str], out_dir: str, *, today: Optional[datetime.date] = None) -> Dict[str, Any]:
    today = today or datetime.date.today()
    entries: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    for product in products:
        rows, why = fetch_product(product)
        if rows is None:
            errors.append({"product": product, "reason": why})
            continue
        entries.extend(to_ledger(product, rows, today=today))
    ledger = {"schema": "bts-sbom.eol-ledger.v1", "source": "endoflife.date",
              "fetched_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
              "entries": entries, "errors": errors,
              "counts": {s: sum(1 for e in entries if e["state"] == s)
                         for s in ("eol", "scheduled", "supported")}}
    os.makedirs(out_dir, exist_ok=True)
    p = os.path.join(out_dir, "eol_ledger.json")
    _write(p, json.dumps(ledger, ensure_ascii=False, indent=1))
    return ledger


def load_ledger(path: str) -> List[Dict[str, Any]]:
    """The ledger file rewrite-candidates --eol consumes; a foreign file is refused, not guessed."""
    with open(path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    if doc.get("schema") != "bts-sbom.eol-ledger.v1":
        raise ValueError("not a bts-sbom EOL ledger (%s)" % str(doc.get("schema"))[:40])
    return doc.get("entries") or []


def render_md(ledger: Dict[str, Any]) -> str:
    c = ledger.get("counts") or {}
    lines = ["# EOL 원장 (endoflife.date) — %s" % ledger.get("fetched_at"), "",
             "eol %d · scheduled %d · supported %d · 오류 %d건" % (
                 c.get("eol", 0), c.get("scheduled", 0), c.get("supported", 0), len(ledger.get("errors") or [])), ""]
    err = ledger.get("errors") or []
    if err:
        lines += ["조회 실패(제품별 기록 — 추정으로 채우지 않는다):"] + ["- %s: %s" % (e["product"], e["reason"]) for e in err]
        lines.append("")
    lines += ["| 제품 | 사이클 | 상태 | EOL 날짜 | latest |", "|---|---|---|---|---|"]
    lines += ["| %s | %s | %s | %s | %s |" % (e["package"], e["cycle"], e["state"], e["eol_date"] or "-", e["latest"])
              for e in (ledger.get("entries") or [])[:25]]
    lines += ["", "이 원장은 rewrite-candidates --eol 로 소비된다 — state=scheduled는 문맥 전용 신호(단독 트리거 금지)."]
    return "\n".join(lines) + "\n"
