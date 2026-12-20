# -*- coding: utf-8 -*-
"""uiux_gate.py: the deterministic web-console audit against the AI_UIUX guide
(F:/REA projects/AI_UIUX_가이드; AC: BSA-AC-1328).

계약: 게이트는 웹 자산의 실측값만 본다(대비는 WCAG 공식 계산, 구조는 정규식 대조). 현재 자산에서
전 항목 PASS여야 하고, 고장난 자산 fixture에서는 FAIL을 보고한다 — 점수를 지어내지 않는다.
"""
import importlib.util
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # tests/bts_sbom_app -> tests -> repo root
GATE = os.path.join(ROOT, "usertest", "uiux_gate.py")


def _load():
    spec = importlib.util.spec_from_file_location("uiux_gate", GATE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_gate_passes_on_the_real_assets(tmp_path, monkeypatch):
    """AC: BSA-AC-1328 — 실제 웹 자산에서 10개 검사 전부 PASS·리포트 파일 산출."""
    mod = _load()
    monkeypatch.setattr(mod, "OUT", str(tmp_path / "uiux_gate.json"))
    rc = mod.main()
    assert rc == 0
    report = json.load(open(tmp_path / "uiux_gate.json", encoding="utf-8"))
    assert report["pass"] is True
    names = {c["check"] for c in report["checks"]}
    assert {"html.lang", "html.h1", "aria-live", "focus-visible", "reduced-motion",
            "contrast", "touch-target", "motion-budget", "reading-width", "semantic-tokens"} == names
    # 대비 수치는 WCAG 공식 계산값 — 본문 조합 7쌍이 모두 4.5:1 이상
    assert all(r["ratio"] >= 4.5 for r in report["contrast_pairs"])


def test_gate_fails_on_a_broken_fixture(tmp_path, monkeypatch):
    """고장난 자산(lang 누락·대비 붕괴)에서는 FAIL을 정직히 보고한다 — 점수 지어내기 금지."""
    mod = _load()
    web = tmp_path / "web"
    (web / "css").mkdir(parents=True)
    (web / "index.html").write_text('<html lang="en"><body><h1>x</h1><h1>y</h1></body></html>', encoding="utf-8")
    (web / "css" / "semantic.css").write_text(":root{--sem-negative:#111111}", encoding="utf-8")   # css/tokens.css is pinned; the semantic layer is semantic.css
    (web / "bts_console.css").write_text("", encoding="utf-8")
    (web / "bts_chat_panel.js").write_text("", encoding="utf-8")
    monkeypatch.setattr(mod, "WEB", str(web))
    monkeypatch.setattr(mod, "OUT", str(tmp_path / "uiux_gate.json"))
    rc = mod.main()
    assert rc == 1
    report = json.load(open(tmp_path / "uiux_gate.json", encoding="utf-8"))
    assert report["pass"] is False
    failed = {c["check"] for c in report["checks"] if not c["pass"]}
    assert "html.lang" in failed and "html.h1" in failed and "aria-live" in failed
