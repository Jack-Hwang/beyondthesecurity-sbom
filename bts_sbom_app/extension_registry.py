"""The extension-points registry (the PICKLE E1~E6 + 5-stage verification gate port).

The corpus' rule: ``the scope that updates without an app rebuild IS the extension boundary``,
and every externally-supplied axis must pass an independent verification gate BEFORE it is
installed - a failed gate leaves the disk untouched and the previous state live. This registry
inventories OUR tool's own extension axes with their verified facts, and ``verify_gates()``
runs live fail-closed probes against the machine-checkable loaders (a corrupt input must be
refused by name, never half-loaded). Not every axis is externally supplied - entries say so
honestly instead of pretending all six are OTA-able.
AC: BSA-AC-1334.
"""
from __future__ import annotations

import json
import os
import tempfile
from typing import Any, Dict, List

EXTENSIONS: List[Dict[str, Any]] = [
    {"id": "E1", "axis": "정책 규칙 (rules/ 폴더)", "external": True,
     "pickle_axis": "보안 로직 (secure-program.js)",
     "loader": "bts_sbom_app.sblo.rules.load_rules_dir",
     "gate": "9-함수 계약 검증(ids/name/tags/detailed_description/test_language/test_entity/check/"
             "define_options/test_global) - 미충족 폴더는 ValueError로 기각",
     "fail_closed": "손상 규칙 폴더는 적재 시점에 명명 거부, 부분 적재 없음",
     "probe": "rules_corrupt_folder_refused"},
    {"id": "E2", "axis": "정책 엔진 레이어 (RCL03 설정 JSON)", "external": True,
     "pickle_axis": "보안 로직 (capability 정책)",
     "loader": "bts_sbom_app.policy_engine.load_settings",
     "gate": "레이어별 파싱 - 파스 오류는 parse_errors에 수집되고 해당 레이어만 무시",
     "fail_closed": "손상 레이어는 기록 후 스킵, 판정기는 닫힌 채 유지",
     "probe": "policy_corrupt_layer_recorded_not_loaded"},
    {"id": "E3", "axis": "LLM 설정 (evidence/.llm_config.json)", "external": True,
     "pickle_axis": "진입점 (environment 문서)",
     "loader": "bts_sbom_app.cli._client -> bts_sbom_app.llm.ChatClient",
     "gate": "설정 파싱 실패 시 LLMUnavailable - 결정론 경로로 저하(서비스는 계속)",
     "fail_closed": "손상 설정은 LLM 경로만 닫고 엔진은 결정론 모드 유지",
     "probe": "llm_corrupt_config_degrades_named"},
    {"id": "E4", "axis": "Book KB 서재 (evidence/books/)", "external": True,
     "pickle_axis": "콘텐츠 번들 (public.ndjson 청크)",
     "loader": "bts_sbom_app.books.build",
     "gate": "적재 파이프라인: 추출 -> 제목 정제 -> sha256 내용 주소 파일명 -> junk-ratio 게이트",
     "fail_closed": "빌드는 명시적 단계 - 실패 파일은 색인에 들어가지 않음",
     "probe": None,                                        # 파이프라인 게이트는 build 테스트가 담당
     },
    {"id": "E5", "axis": "EA 교환 아티팩트 (profiles/ UMLProfile XML)", "external": False,
     "pickle_axis": "어휘 (vocabulary.json)",
     "loader": "우리 코드가 적재하지 않음 - Sparx EA import용 교환 파일",
     "gate": "EA 자체 파서가 검증; 저장소 측 게이트는 speclint/doclint 문서 규율",
     "fail_closed": "해당 없음(코드 적재 경로 없음)", "probe": None},
    {"id": "E6", "axis": "A2UI 카탈로그 (ui_cards.py)", "external": False,
     "pickle_axis": "화면 (SDUI 번들)",
     "loader": "코드 정의 카탈로그 - 외부 공급 아님",
     "gate": "카탈로그 정확집합 테스트 핀(14종 union)",
     "fail_closed": "해당 없음(외부 공급 경로 없음)", "probe": None},
]


def inventory() -> Dict[str, Any]:
    """The registry as data: six axes, which are externally supplied, and each one's gate."""
    return {"count": len(EXTENSIONS),
            "external": [e["id"] for e in EXTENSIONS if e["external"]],
            "code_defined": [e["id"] for e in EXTENSIONS if not e["external"]],
            "axes": [{k: v for k, v in e.items()} for e in EXTENSIONS],
            "source": "PICKLE 플랫폼 에이전트 아키텍처 - 확장 지점 6종 E1~E6 MECE + v110 5단 검증 관문"}


def verify_gates() -> Dict[str, Any]:
    """Run the live fail-closed probes for the axes that have one. A probe PASSES when the
    corrupt input is refused by name (or cleanly degraded) with no half-installed state."""
    results: List[Dict[str, Any]] = []
    for e in EXTENSIONS:
        if not e.get("probe"):
            continue
        fn = _PROBES.get(e["probe"])
        if fn is None:
            results.append({"id": e["id"], "probe": e["probe"], "status": "not_implemented"})
            continue
        try:
            detail = fn()
            results.append({"id": e["id"], "probe": e["probe"], "status": "pass", "detail": detail})
        except AssertionError as exc:
            results.append({"id": e["id"], "probe": e["probe"], "status": "fail", "detail": str(exc)})
    return {"probes": results,
            "passed": sum(1 for r in results if r["status"] == "pass"),
            "failed": sum(1 for r in results if r["status"] == "fail")}


# ── the live probes ───────────────────────────────────────────────────────────
def _probe_rules_corrupt_folder_refused() -> str:
    from .sblo import rules as rules_mod
    with tempfile.TemporaryDirectory() as td:
        bad = os.path.join(td, "sbom_broken_rule")
        os.makedirs(bad)
        with open(os.path.join(bad, "check.py"), "w", encoding="utf-8") as fh:
            fh.write("def ids():\n    return ()\n")            # declares no ids -> contract refusal
        try:
            rules_mod.load_rule(bad)
        except ValueError as exc:
            assert "misses contract functions" in str(exc), str(exc)
            return "ValueError: %s" % str(exc)[:80]
        raise AssertionError("corrupt rule folder loaded without refusal")


def _probe_policy_corrupt_layer_recorded_not_loaded() -> str:
    from . import policy_engine
    with tempfile.TemporaryDirectory() as td:
        good = os.path.join(td, "good.json")
        torn = os.path.join(td, "torn.json")
        with open(good, "w", encoding="utf-8") as fh:
            fh.write('{"permissions": {"deny": ["sblo_export"]}}')
        with open(torn, "w", encoding="utf-8") as fh:
            fh.write('{"rules": {"deny": [{"tool": "x"')       # torn JSON
        st = policy_engine.load_settings(
            env={policy_engine.ENV_MANAGED: good, policy_engine.ENV_POLICY: torn}, home=td)
        assert st is not None, "the valid layer must still load beside a torn one"
        assert st.rules("deny"), "the valid layer's rules vanished when a sibling layer was torn"
        assert st.statuses.get("cli", "").startswith("error:"), \
            "the torn layer was not recorded with its error status: %r" % st.statuses.get("cli")
        return "valid layer loaded (%d deny rules), torn layer recorded as %r - never half-loaded" % (
            len(st.rules("deny")), st.statuses.get("cli"))


def _probe_llm_corrupt_config_degrades_named() -> str:
    from . import llm
    with tempfile.TemporaryDirectory() as td:
        cfg = os.path.join(td, "llm.json")
        with open(cfg, "w", encoding="utf-8") as fh:
            fh.write('{"azure_api_key": "k", "azure_base_url": "http://x"')    # torn JSON
        old = os.environ.get("BTS_SBOM_LLM_CONFIG")
        os.environ["BTS_SBOM_LLM_CONFIG"] = cfg
        try:
            c = llm.ChatClient.from_env()
        finally:
            if old is None:
                os.environ.pop("BTS_SBOM_LLM_CONFIG", None)
            else:
                os.environ["BTS_SBOM_LLM_CONFIG"] = old
        assert c.provider != "azure", "a torn config was parsed into an azure client?!"
        return "torn config ignored: provider=%s (the deterministic path stays live)" % c.provider


_PROBES = {
    "rules_corrupt_folder_refused": _probe_rules_corrupt_folder_refused,
    "policy_corrupt_layer_recorded_not_loaded": _probe_policy_corrupt_layer_recorded_not_loaded,
    "llm_corrupt_config_degrades_named": _probe_llm_corrupt_config_degrades_named,
}
