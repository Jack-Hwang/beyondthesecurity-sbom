"""AC: BSA-AC-1286. The clean-room test-runner hardening (the course corpus's ROA04 Run contract, adopted
2026-11-29): generated/legacy test subprocesses run in Python's isolated mode (-I) with an EXPLICIT path
bootstrap so the only sys.path entries a child gains are the work folder and the declared test-only helper
dir - a PYTHONPATH set around the child is ignored; captured output is capped per stream (64 KiB default)
with an honest truncated flag and a killed runaway; the timeout path still kills the child; and a real
run_adopted_tests pass resolves the flat module and the helper package end to end."""
from __future__ import annotations

import io
import os
import sys
import textwrap

from bts_sbom_app import reimpl


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    io.open(path, "w", encoding="utf-8", newline="\n").write(textwrap.dedent(text))


def test_run_capped_caps_stream_and_flags_truncation(tmp_path):
    big = "print('x' * 200_000)"
    r = reimpl._run_capped([sys.executable, "-X", "utf8", "-c", big], cwd=str(tmp_path),
                           env=os.environ.copy(), timeout=60, cap=4096)
    assert r["code"] == 0 and r["timeout"] is False
    assert r["truncated"] is True and len(r["stdout"]) == 4096   # capped, not unbounded


def test_run_capped_timeout_kills_child(tmp_path):
    r = reimpl._run_capped([sys.executable, "-X", "utf8", "-c", "import time; time.sleep(30)"],
                           cwd=str(tmp_path), env=os.environ.copy(), timeout=1)
    assert r["timeout"] is True and r["code"] is None            # killed, honest timeout verdict


def test_isolated_mode_ignores_surrounding_pythonpath(tmp_path):
    work = tmp_path / "work"
    parent = tmp_path / "src"
    _write(str(work / "mod.py"), "VALUE = 41\n")
    _write(str(parent / "helperpkg" / "__init__.py"), "ONE = 1\n")
    _write(str(work / "test_mod.py"),
          "import mod\nimport helperpkg\nassert mod.VALUE + helperpkg.ONE == 42\nprint('Ran 1 test')\n")
    argv = [sys.executable, "-I", "-X", "utf8", "-c",
            reimpl._RUN_BOOTSTRAP_HEAD + "runpy.run_path(sys.argv[1], run_name='__main__')",
            os.pathsep.join([str(parent), str(work)]), str(work / "test_mod.py")]
    env = os.environ.copy()
    env["PYTHONPATH"] = r"Z:\nonexistent\garbage"                # with -I this is IGNORED, not inherited
    r = reimpl._run_capped(argv, cwd=str(work), env=env, timeout=60)
    assert r["code"] == 0 and r["truncated"] is False, r["stdout"] + r["stderr"]  # helper resolved via explicit bootstrap


def test_run_adopted_tests_end_to_end_under_isolation(tmp_path):
    src = tmp_path / "src"                                       # the analysed component tree...
    _write(str(src / "__init__.py"), "")                         # (the helper package lives BESIDE it, per the
    _write(str(tmp_path / "helperpkg" / "__init__.py"), "ONE = 1\n")  #  production convention: parent injection)
    work = tmp_path / "work"
    _write(str(work / "mod.py"), "VALUE = 41\n")                 # the flat reimplementation the oracle grades
    test = tmp_path / "upstream_test.py"
    _write(str(test), """
        import unittest
        class T(unittest.TestCase):
            def test_grade(self):
                import mod, helperpkg
                self.assertEqual(mod.VALUE + helperpkg.ONE, 42)
        if __name__ == '__main__':
            unittest.main()
    """)
    res = reimpl.run_adopted_tests(str(work), {"tests": [str(test)], "data": []},
                                   source_root=str(src))          # the lane does the copy into work itself
    assert res["ran"] is True and res["ok"] is True and res["skipped"] == []
    assert "OK" in res["tail"]                                   # helper + flat module resolved under -I, explicitly


def test_runaway_print_in_legacy_suite_is_capped(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    runaway = tmp_path / "test_runaway.py"
    _write(str(runaway), "for _ in range(100000):\n    print('x' * 512)\n")
    before = runaway.read_bytes()
    res = reimpl.run_adopted_tests(str(work), {"tests": [str(runaway)], "data": []})
    assert res["ran"] is True
    assert res["skipped"] and res["skipped"][0]["file"] == "test_runaway.py"  # zero unittest cases -> honest skip
    assert "truncated" in res["tail"]                                          # the cap flag rode to the tail
    assert runaway.read_bytes() == before                                      # the origin file is untouched
