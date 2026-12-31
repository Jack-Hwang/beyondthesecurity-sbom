"""Understand · EA surface reporting (round 59 - the INTEGRATION direction: the 0.7.x REA modules
were implemented with their own suites but had NO product entry point; this module delegates to
them so the measured surfaces reach the CLI and the API. No new analysis logic - every number is
the underlying module's own output, reported with its availability honestly when the REA carve
data is absent from this machine (rea_contracts REA_ROOT_CANDIDATES).
AC: BSA-AC-1575 (understand-catalog), BSA-AC-1576 (ea-contracts), BSA-AC-1577 (ea-model-verify,
umlprofile-validate).
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from .sblo import ea_rea6, rea_contracts


def check_understand() -> Dict[str, Any]:
    """The Understand measured surfaces: the CodeCheck catalog, the upython API reflection,
    the EA language hit catalog. available=False is reported, never synthesised."""
    cc = rea_contracts.load_codecheck_ids()
    up = rea_contracts.load_upython_api()
    lang = rea_contracts.ea_language_catalog()
    langs = lang.get("languages") or {}
    top = sorted(langs.items(), key=lambda kv: -kv[1])[:8] if isinstance(langs, dict) else []
    return {"kind": "understand-catalog", "status": "measured" if cc.get("available") else "unavailable",
            "codecheck": {"available": cc.get("available", False), "count": cc.get("count", 0),
                          "families": cc.get("families", {}),
                          "method_counts": cc.get("method_counts", {}),
                          "reason": cc.get("reason", "")},
            "upython": {"available": up.get("available", False), "class_count": up.get("class_count", 0),
                        "classes": sorted((up.get("classes") or {}).keys()),
                        "reason": up.get("reason", "")},
            "languages": {"count": len(langs), "top": top},
            "note": "REA 카빙 데이터(understand_rea/r7_evidence)가 있는 머신에서만 측정된다 - 없으면 unavailable이 정답"}


def check_ea() -> Dict[str, Any]:
    """The EA measured surfaces: the verification contract (6 methods), the java surface,
    the carved UMLProfile catalog (33 profiles from the EA 17.2 R6 carve)."""
    vc = rea_contracts.ea_verification_contract()
    js = rea_contracts.ea_java_surface()
    cp = ea_rea6.catalog_profiles()
    return {"kind": "ea-contracts", "status": "measured",
            "verification_contract": {"methods": vc.get("methods", []),
                                      "count": len(vc.get("methods", [])),
                                      "principle": vc.get("principle", "")},
            "java_surface": {"count": js.get("count", 0),
                             "classes": sorted(js.get("classes") or [])},
            "profiles": {"count": cp.get("count", 0), "source": cp.get("source", "")},
            "note": "EA 17.2 설치물 R6 카빙(r6_evidence)의 측정값 — 검증은 외부 호출 가능 계약으로 출하(R6-4)"}


def check_model_verify(db_path: str) -> Dict[str, Any]:
    """The 94-table ground-truth gate over a built sblo model DB (the R7 stage-A check)."""
    if not os.path.isfile(db_path):
        return {"kind": "ea-model-verify", "status": "not_present", "reason": "model DB %s not found - sblo 스캔이 만든 스토어 경로를 지정한다" % db_path}
    r = ea_rea6.verify_model_tables(db_path)
    out = dict(r)
    out["status"] = "measured"
    out["kind"] = "ea-model-verify"
    out["core_total"] = len(r.get("core_covered") or [])
    out["note"] = ("코어 %d/%d 완전·커버리지 %.1f%%는 정직 부분이다 — EA 정본 94 전체가 아니다. "
                   "missing은 이름 그대로 남기고, sec_*/replication은 우리 것으로 귀속 선언한다.") % (
        len(r.get("core_covered") or []), len(r.get("core_covered") or []), r.get("covered_pct", 0.0))
    return out


def check_umlprofile(profile_path: str) -> Dict[str, Any]:
    """The UMLProfile grammar validator over a carved EA profile XML (the R6 gate)."""
    if not os.path.isfile(profile_path):
        return {"kind": "umlprofile-validate", "status": "not_present", "reason": "profile file %s not found" % profile_path}
    with open(profile_path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    r = ea_rea6.validate_umlprofile(text)
    out = dict(r)
    out["status"] = "measured" if r.get("ok") else "invalid"
    out["file"] = os.path.basename(profile_path)
    return out


def render_md(res: Dict[str, Any]) -> str:
    kind = res.get("kind", "")
    if res.get("status") == "not_present":
        return "# %s\n\n- %s\n" % (kind or "surface", res.get("reason", ""))
    if res.get("status") == "unavailable":
        return "# Understand 측정 표면\n\n- 이 머신에 REA 카빙 데이터가 없다(%s) — unavailable이 정답이고 상태를 지어내지 않는다.\n" % res.get("codecheck", {}).get("reason", "")
    if kind == "understand-catalog":
        cc, up = res["codecheck"], res["upython"]
        lines = ["# Understand 측정 표면 [O]", "",
                 "- CodeCheck: **%d checks** available=%s" % (cc["count"], cc["available"]),
                 "- 계측법 사다리: " + ", ".join("%s %d" % (k, v) for k, v in sorted(cc.get("method_counts", {}).items()) if isinstance(v, int)),
                 "- families: " + ", ".join("%s %d" % (k, v) for k, v in list(cc.get("families", {}).items())[:8]),
                 "- upython API: **%d classes** available=%s" % (up["class_count"], up["available"]),
                 "- upython classes: " + ", ".join(up["classes"][:12]),
                 "- EA 언어 히트: " + ", ".join("%s %d" % (k, v) for k, v in res["languages"]["top"])]
        lines += ["", res["note"]]
        return "\n".join(lines) + "\n"
    if kind == "ea-contracts":
        vc, pr = res["verification_contract"], res["profiles"]
        lines = ["# EA 검증 계약 · 카탈로그 [O]", "",
                 "- 검증 계약(%d methods): %s" % (vc["count"], ", ".join(vc["methods"])),
                 "- 원칙: %s" % vc["principle"],
                 "- java surface: %d classes" % res["java_surface"]["count"],
                 "- UMLProfile 카탈로그: **%d profiles** — %s" % (pr["count"], pr["source"])]
        lines += ["", res["note"]]
        return "\n".join(lines) + "\n"
    if kind == "ea-model-verify":
        lines = ["# EA 94테이블 정본 게이트 [O]", "",
                 "- 우리 스키마 %d 테이블 vs EA 정본 %d" % (res["measured_total"], res["base_total"]),
                 "- 코어 %d/%d 완전 | 커버리지 **%.1f%%**(정직 부분)" % (
                     len(res.get("core_covered") or []), res.get("core_total", 10), res.get("covered_pct", 0.0)),
                 "- missing %d테이블 이름 명시 | extra_ours %d(sec_*/replication 귀속)" % (
                     len(res.get("missing") or []), len(res.get("extra_ours") or [])),
                 "", res["note"]]
        return "\n".join(lines) + "\n"
    if kind == "umlprofile-validate":
        c = res.get("checks") or {}
        lines = ["# UMLProfile 문법 검증 [O]", "",
                 "- 파일: %s | ok: **%s**" % (res.get("file"), res.get("ok"))]
        lines += ["- %s: %s" % (k, v) for k, v in c.items()]
        if res.get("failed"):
            lines += ["- FAILED: " + ", ".join(res["failed"])]
        return "\n".join(lines) + "\n"
    return "# surface\n\n- %s\n" % json.dumps(res, ensure_ascii=False, default=str)[:200]


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    base = res.get("kind", "surface").replace("-", "_")
    p1 = os.path.join(out_dir, base + ".md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, base + ".json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1, default=str))
    return [p1, p2]
