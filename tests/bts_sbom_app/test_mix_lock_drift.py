"""Round 66: Mix.lock manifest vs lockfile drift (the Elixir extension, clean-room) - the
pessimistic operator translated per component count (two-part tilde = major bump, three-part
= minor bump), git/path deps unknown_req, the family classes.
AC: BSA-AC-1584.
"""
from __future__ import annotations

import os

from bts_sbom_app.mix_lock_drift import (_elixir_req, analyse, parse_mix_exs,
                                         parse_mix_lock, write_report)

MIX_EXS = """defmodule App.MixProject do
  use Mix.Project
  defp deps do
    [
      {:phoenix, "~> 1.7.0"},
      {:jason, "~> 1.4"},
      {:ecto, ">= 3.10.0"},
      {:local_dep, path: "../local"},
      {:ecto_sql, "~> 3.10.0"},
    ]
  end
end
"""

MIX_LOCK_LINES = '''
"phoenix": {:hex, :phoenix, "1.7.10", "hash1", "ok", "mix.exs"},
"jason": {:hex, :jason, "1.4.4", "hash2", "ok", "mix.exs"},
"ecto": {:hex, :ecto, "3.11.0", "hash3", "ok", "mix.exs"},
"ecto_sql": {:hex, :ecto_sql, "3.10.2", "hash4", "ok", "mix.exs"},
"stray": {:hex, :stray, "2.0.0", "hash5", "ok", "mix.exs"},
'''


def _project(tmp_path, exs=MIX_EXS, lock=MIX_LOCK_LINES):
    (tmp_path / "mix.exs").write_text(exs, encoding="utf-8")
    (tmp_path / "Mix.lock").write_text(lock, encoding="utf-8")
    return str(tmp_path)


def test_elixir_req_translation():
    assert _elixir_req("~> 1.4") == "^1.4"                   # 2 parts -> major bump caret
    assert _elixir_req("~> 3.10.0") == "~3.10.0"             # 3 parts -> minor bump tilde
    assert _elixir_req(">= 3.10.0") == ">= 3.10.0"           # passes through
    assert _elixir_req("1.2.3") == "1.2.3"                   # exact stays exact


def test_parse_exs_and_lock(tmp_path):
    (tmp_path / "mix.exs").write_text(MIX_EXS, encoding="utf-8")
    (tmp_path / "Mix.lock").write_text(MIX_LOCK_LINES, encoding="utf-8")
    deps = parse_mix_exs(str(tmp_path / "mix.exs"))
    lock = parse_mix_lock(str(tmp_path / "Mix.lock"))
    assert deps["phoenix"] == "~> 1.7.0"
    assert "path:" in deps["local_dep"]                    # raw shape kept for display
    assert lock["phoenix"] == "1.7.10" and lock["stray"] == "2.0.0"


def test_class_matrix(tmp_path):
    res = analyse(_project(tmp_path))
    assert res["counts"] == {"matched": 4, "drifted": 0, "manifest_only": 0,
                             "lock_only": 1, "unknown_req": 1}
    # phoenix ~1.7.0 -> ^1.7 matched 1.7.10; jason ~1.4 -> ^1.4 matched 1.4.4;
    # ecto >= 3.10 matched 3.11; ecto_sql ~3.10.0 matched 3.10.2; local unknown_req;
    # stray lock_only


def test_pessimistic_minor_drift_named(tmp_path):
    lock = MIX_LOCK_LINES.replace('"3.10.2"', '"3.11.0"')    # beyond the minor bump <3.11
    res = analyse(_project(tmp_path, lock=lock))
    drifted = next(r for r in res["rows"] if r["cls"] == "drifted" and r["name"] == "ecto_sql")
    assert drifted["locked"] == "3.11.0"                     # 3.11 exceeds the minor bump <3.11


def test_absent_unmeasured(tmp_path):
    void = tmp_path / "void"
    void.mkdir()
    assert analyse(str(void))["status"] == "absent"
    (tmp_path / "lonly").mkdir()
    (tmp_path / "lonly" / "Mix.lock").write_text(MIX_LOCK_LINES, encoding="utf-8")
    assert analyse(str(tmp_path / "lonly"))["status"] == "unmeasured"


def test_report_written(tmp_path):
    res = analyse(_project(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "비관연산자" in md and "수동 명령" in md
    assert res["status"] == "measured"


def test_cli_mix_lock_drift(tmp_path):
    from bts_sbom_app.cli import main
    _project(tmp_path)
    rc = main(["mix-lock-drift", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "mix_lock_drift.json")
