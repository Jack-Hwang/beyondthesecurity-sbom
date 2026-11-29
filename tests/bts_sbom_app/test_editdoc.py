"""The edit-version contract (OpenAI.zip corpus round 4, ROA04 adopted): only PATCH edits are undoable, a
direct user edit makes earlier patch edits final, undo/redo are parallel stacks, and the five-kind preview
classifier decides declared languages first with content sniffing for generic ones; the network gate trio
maps onto our HITL vocabulary.
AC: BSA-AC-1297"""
from __future__ import annotations

import pytest

from bts_sbom_app import editdoc as ed


# ---------------------------------------------------------------- versions + undo/redo (measured D-06)
def test_patch_edits_are_undoable_and_redo_parallel():
    d = ed.EditDoc(text="alpha beta gamma")
    assert d.records[0]["source"] == "create"
    d.patch_edit(lambda t: t.replace("beta", "BETA"), op="fix-beta")
    assert d.text == "alpha BETA gamma" and d.can_undo() and not d.can_redo()
    d.undo()
    assert d.text == "alpha beta gamma" and d.can_redo() and not d.can_undo()
    d.redo()
    assert d.text == "alpha BETA gamma" and d.can_undo() and not d.can_redo()
    srcs = [r["source"] for r in d.records]
    assert srcs == ["create", "patch", "undo", "redo"]               # the measured record sources


def test_user_edit_finalizes_patch_edits():
    d = ed.EditDoc(text="one")
    d.patch_edit(lambda t: t + "-patched")
    d.user_edit("one two three")                                     # direct user edit
    assert not d.can_undo() and not d.can_redo()                     # the measured D-06: edits become final
    with pytest.raises(ed.EditError):
        d.undo()
    assert [r["source"] for r in d.records][-1] == "user"


def test_selection_edits_and_bounds():
    d = ed.EditDoc(text="keep CHANGE keep")
    d.patch_edit(lambda s: s.upper(), selection=(5, 10), op="shout")
    assert d.text == "keep CHANGE keep".replace("CHANGE", "CHANGE")  # already upper - identity check below
    d2 = ed.EditDoc(text="keep this lower")
    d2.patch_edit(lambda s: s.upper(), selection=(5, 9))
    assert d2.text == "keep THIS lower" and d2.records[-1]["selection"] == [5, 9]
    with pytest.raises(ed.EditError):
        d2.patch_edit(lambda s: s, selection=(9, 3))                 # start >= end
    with pytest.raises(ed.EditError):
        d2.patch_edit(lambda s: s, selection=(0, 4), new_language="py")   # language needs a whole-document edit
    with pytest.raises(ed.EditError):
        d2.patch_edit(lambda s: 42)                                  # transformer must return text


def test_new_patch_edit_clears_the_redo_stack():
    d = ed.EditDoc(text="a")
    d.patch_edit(lambda t: t + "b")
    d.undo()
    assert d.can_redo()
    d.patch_edit(lambda t: t + "c")                                  # a new edit kills the redo future
    assert not d.can_redo() and d.text == "ac" and d.can_undo()


# ---------------------------------------------------------------- the preview classifier (measured D-07)
def test_declared_language_decides_first():
    assert ed.detect_preview("html", "not really html") == "html"    # declared wins, no sniffing
    assert ed.detect_preview("mermaid", "whatever") == "mermaid"
    assert ed.detect_preview("tsx", "anything") == "react"
    assert ed.detect_preview("vega-lite", "x") == "vega"
    assert ed.detect_preview("python", "<html>") is None             # non-generic languages never sniff


def test_sniff_fallback_for_generic_languages():
    assert ed.detect_preview("", "<!DOCTYPE html><html>") == "html"
    assert ed.detect_preview("text", "<?xml version='1'?><svg></svg>") == "svg"
    assert ed.detect_preview("json", '{"$schema": "https://vega.github.io/schema/vega/v5.json"}') == "vega"
    assert ed.detect_preview("json", '{"mark": "bar", "encoding": {}}') == "vega"
    assert ed.detect_preview("js", "import x from 'react';\n<div/>") == "react"
    assert ed.detect_preview("", "flowchart TD\n A-->B") == "mermaid"
    assert ed.detect_preview("", "just words") is None
    assert ed.detect_preview("js", "console.log('no react tag')") is None


def test_preview_shape_and_network_gate_trio():
    assert ed.preview("code", "html", "<p>x") == {"type": "html", "status": "ok"}
    assert ed.preview("writing", "html", "<p>x") == {"type": None, "status": "none"}   # non-code: none
    assert ed.preview("code", "python", "print(1)") == {"type": None, "status": "none"}
    assert ed.preview("code", "html", "<p>x", gate="needs_approval")["status"] == "needs_approval"
    assert ed.network_gate(False) == "ok"                            # nothing to gate
    assert ed.network_gate(True, approved=False) == "needs_approval"
    assert ed.network_gate(True, approved=True) == "ok"
    assert ed.network_gate(True, approved=False, lockdown=True) == "refused_lockdown"
    assert ed.network_gate(True, approved=True, lockdown=True) == "refused_lockdown"   # lockdown refuses even approved


# ---------------------------------------------------------------- the patch-lane wiring (undo/redo snapshots)
def test_patch_swap_restores_recorded_snapshots(tmp_path, monkeypatch):
    """The same approval digest gates undo/redo (a snapshot swap is a write action); restoring swaps the
    recorded PRE/POST tree over the work copy; no versions recorded is a named status."""
    import json
    import os
    from bts_sbom_app import actions as act

    root = tmp_path / "proj" / "demo"
    root.mkdir(parents=True)
    (root / "f.txt").write_text("PRE", encoding="utf-8")
    pre = tmp_path / "snap_pre"
    post = tmp_path / "snap_post"
    pre.mkdir()
    (pre / "f.txt").write_text("PRE", encoding="utf-8")
    post.mkdir()
    (post / "f.txt").write_text("POST", encoding="utf-8")
    rec = {"name": "demo", "plans": [{"component": "zlib", "status": "upgrade", "safe_version": "1.3.2",
                                      "ecosystem": "pypi", "current_version": "1.3.1"}]}
    digest = act.plan_token(rec)
    saved = {"patch": {"status": "applied", "work_copy": str(root),
                       "versions": {"pre": str(pre), "post": str(post)}}}
    # the actions session reads records via cli.project_records(evidence) -> {"demo": (folder, record)}
    ev = tmp_path / "ev"
    ev.mkdir()
    recs = tmp_path / "records.json"
    recs.write_text(json.dumps({"demo": [str(root), saved]}), encoding="utf-8")
    import bts_sbom_app.cli as cli
    monkeypatch.setattr(cli, "project_records", lambda _e: {"demo": (str(root), saved)})
    sess = act.ChatActions(str(tmp_path), str(ev), offline=True)

    bad = sess.patch_undo(rec, "wrong-token")
    assert bad["status"] == "digest_mismatch"                        # the same HITL discipline as apply
    miss = act.ChatActions(str(tmp_path), str(ev), offline=True).patch_undo({"name": "ghost"}, digest)
    assert miss["status"] in ("digest_mismatch", "no_versions")      # a record without versions is named, not silent
    r = sess.patch_undo(rec, digest)
    assert r["status"] == "restored" and r["side"] == "pre"
    assert (root / "f.txt").read_text(encoding="utf-8") == "PRE"     # the work copy is the PRE tree again
    r2 = sess.patch_redo(rec, digest)
    assert r2["status"] == "restored" and (root / "f.txt").read_text(encoding="utf-8") == "POST"
    audit = (ev / "approvals.jsonl").read_text(encoding="utf-8")
    assert "patch_undo" in audit and "patch_redo" in audit
