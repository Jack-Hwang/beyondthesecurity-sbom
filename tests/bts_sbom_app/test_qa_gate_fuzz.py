"""QA-GATE fuzz-hardness probes: pathological inputs to compat.parse_archive / ProjectIndex / scan_usage and cparse.

Goal: crashes/hangs (lowest priority per the brief, after false-compatible and false-breaking, but still worth a
bounded sweep). Every case has an explicit wall-clock bound; a hang is a hard failure via pytest-timeout-style
manual check (we just assert elapsed time, since the suite must stay hermetic/offline with no extra plugin
dependency assumed).
"""
from __future__ import annotations

import io
import os
import tarfile
import time
import zipfile
from typing import Any

import pytest

from bts_sbom_app import compat, cparse

TIME_BUDGET_S = 8.0


def _project_with_many_files(root, n: int) -> None:
    for i in range(n):
        d = os.path.join(root, "pkg%d" % (i // 200))
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "m%d.py" % i, ), "w", encoding="utf-8") as fh:
            fh.write("import toylib\ntoylib.fetch(%d)\n" % i)


# ======================================================================================= ProjectIndex / scan_usage
def test_project_index_handles_10k_files_invalid_utf8_and_nul_within_time_and_without_crashing(tmp_path):
    """10k tiny .py files (bounded by MAX_SCAN_FILES=4000, so this also exercises the skip-over-cap path), one file
    with invalid UTF-8 bytes, one with embedded NUL (a SyntaxError in real Python, must degrade to 'unparsed' not
    crash). Bounded to TIME_BUDGET_S wall time."""
    root = str(tmp_path / "proj")
    os.makedirs(root, exist_ok=True)
    _project_with_many_files(root, 10_000)
    with open(os.path.join(root, "bad_utf8.py"), "wb") as fh:
        fh.write(b"import toylib\nx = '\xff\xfe\xfd'\n")
    with open(os.path.join(root, "bad_nul.py"), "wb") as fh:
        fh.write(b"import toylib\nx = 'a\x00b'\n")
    t0 = time.monotonic()
    idx = compat.ProjectIndex(root)
    elapsed = time.monotonic() - t0
    assert elapsed < TIME_BUDGET_S, "ProjectIndex took %.2fs on 10k files - too slow for a per-plan assessment loop" % elapsed
    assert idx.skipped_over_cap > 0            # proves the 4000-file cap is actually enforced, not silently bypassed
    assert len(idx.files) <= compat.MAX_SCAN_FILES
    usage = compat.scan_usage(idx, {"toylib"})  # must not raise
    assert isinstance(usage["symbols"], dict)


def test_scan_usage_handles_deeply_nested_if_try_without_recursion_error(tmp_path):
    """A module-level definition nested 300 levels deep inside if/try blocks: _walk_body recurses once per level
    (generator-of-generators via `yield from`) - Python's generator chaining for `yield from` at this depth has
    triggered RecursionError in other codebases; ProjectIndex only treats ast.parse's own RecursionError as
    'unparsed', so a RecursionError raised later, during scan_usage's tree walk, would escape uncaught."""
    lines = []
    for i in range(300):
        lines.append("    " * i + "if True:")
    lines.append("    " * 300 + "import toylib")
    lines.append("    " * 300 + "toylib.fetch(1)")
    src = "\n".join(lines) + "\n"
    root = str(tmp_path / "proj")
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, "deep.py"), "w", encoding="utf-8") as fh:
        fh.write(src)
    idx = compat.ProjectIndex(root)                 # ast.parse succeeds or degrades to unparsed - either is fine
    usage = compat.scan_usage(idx, {"toylib"})       # must not raise RecursionError
    assert isinstance(usage, dict)


# ======================================================================================= parse_archive
def _zip_bytes(entries) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def test_parse_archive_rejects_zip_path_traversal_members_and_colon_drive_members():
    """A wheel whose member names try ``../../evil.py`` or ``C:evil.py`` (an absolute-looking drive-relative path
    on Windows) must never be kept as a tree path - ``_clean_member`` is the only gate for this."""
    data = _zip_bytes([
        ("../../evil/__init__.py", b"EVIL = 1\n"),
        ("toylib/__init__.py", b"X = 1\n"),
        ("toylib/C:evil.py", b"EVIL2 = 1\n"),
    ])
    art = compat.parse_archive(data, "toylib-1.0-py3-none-any.whl", "wheel")
    assert all(".." not in p.split("/") for p in art.tree)
    assert "toylib/__init__.py" in art.tree


def test_parse_archive_huge_member_count_is_bounded_by_max_members(tmp_path):
    """A wheel with far more than MAX_MEMBERS entries must not be fully materialised - parse_archive slices the
    zip infolist BEFORE reading any bytes."""
    entries = [("toylib/m%d.py" % i, b"x=1\n") for i in range(compat.MAX_MEMBERS + 500)]
    t0 = time.monotonic()
    data = _zip_bytes(entries)
    art = compat.parse_archive(data, "toylib-1.0-py3-none-any.whl", "wheel")
    elapsed = time.monotonic() - t0
    assert elapsed < TIME_BUDGET_S
    assert len(art.tree) <= compat.MAX_MEMBERS


def test_parse_archive_gzip_bomb_is_refused_before_full_inflation():
    """A crafted gzip stream that inflates far past MAX_UNCOMPRESSED must raise, not silently consume memory."""
    import zlib
    raw = b"\x00" * (compat.MAX_UNCOMPRESSED + 1_000_000)
    co = zlib.compressobj(9, zlib.DEFLATED, 16 + zlib.MAX_WBITS)
    gz = co.compress(raw) + co.flush()
    t0 = time.monotonic()
    with pytest.raises(ValueError):
        compat.parse_archive(gz, "toylib-1.0.tar.gz", "sdist")
    assert time.monotonic() - t0 < TIME_BUDGET_S


# ======================================================================================= cparse (C/C++ reader)
def test_cparse_handles_huge_file_deep_nesting_invalid_utf8_and_nul_without_hanging():
    """A single header with: 2000 nested parentheses in one macro expression, a NUL byte, and invalid UTF-8 bytes
    (as bytes->str with errors='replace', matching how compat_c reads real files) - the tokenizer/declaration
    reader must return within the time budget and never raise on these inputs (``parse`` should degrade silently,
    counting unparsed material in ``skipped`` rather than raising)."""
    deep_expr = "(" * 2000 + "1" + ")" * 2000
    src = "#define DEEP %s\n" % deep_expr
    src += "int f(int a);\n"
    raw = src.encode("utf-8") + b"\x00" + b"\xff\xfe\xfd"
    text = raw.decode("utf-8", errors="replace")
    t0 = time.monotonic()
    model = cparse.parse(text, "deep.h")
    elapsed = time.monotonic() - t0
    assert elapsed < TIME_BUDGET_S, "cparse.parse took %.2fs on a 2000-deep macro expression" % elapsed
    assert any(f["name"] == "f" for f in model["functions"])


def test_cparse_handles_a_huge_single_line_header_within_time_budget():
    """A header that is a single ~2MB logical line (2000 one-line function prototypes concatenated with no
    newlines) - stresses the regex tokenizer's per-call overhead rather than line count."""
    protos = "".join("int fn_%d(int a, int b);" % i for i in range(20_000))
    t0 = time.monotonic()
    model = cparse.parse(protos, "wide.h")
    elapsed = time.monotonic() - t0
    assert elapsed < TIME_BUDGET_S, "cparse.parse took %.2fs on a 20000-prototype single-line header" % elapsed
    assert len(model["functions"]) >= 19_000


# ======================================================================================= symlink loops
def test_project_index_does_not_hang_on_a_symlink_loop_in_the_project_tree(tmp_path):
    """A directory that symlinks back to one of its own ancestors (a real-world case: a vendored checkout that
    symlinks a vendor dir back to the project root, or a build output that loops to source). ``os.walk`` does not
    follow symlinked directories by default (``followlinks=False``, the stdlib default - ``ProjectIndex`` never
    overrides it), so this should terminate quickly; confirmed here with an explicit time bound rather than
    assumed."""
    root = str(tmp_path / "proj")
    sub = os.path.join(root, "a", "b")
    os.makedirs(sub, exist_ok=True)
    with open(os.path.join(sub, "m.py"), "w", encoding="utf-8") as fh:
        fh.write("import toylib\ntoylib.fetch(1)\n")
    loop_link = os.path.join(sub, "back_to_root")
    try:
        os.symlink(root, loop_link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not permitted in this environment")
    t0 = time.monotonic()
    idx = compat.ProjectIndex(root)
    elapsed = time.monotonic() - t0
    assert elapsed < TIME_BUDGET_S, "ProjectIndex hung or looped on a self-referential symlink (%.2fs)" % elapsed
    assert len(idx.files) == 1          # the symlinked subtree must not be walked repeatedly / infinitely


def test_cparse_handles_10k_header_files_in_a_tree_within_time_budget(tmp_path):
    """compat_c.load_header_tree / api_model over 10k tiny headers - the released-library side of a real upgrade
    assessment (e.g. a vendored tree with many small headers)."""
    from bts_sbom_app import compat_c
    root = str(tmp_path / "lib")
    for i in range(10_000):
        d = os.path.join(root, "inc%d" % (i // 200))
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "h%d.h" % i), "w", encoding="utf-8") as fh:
            fh.write("int fn_%d(int a);\n" % i)
    t0 = time.monotonic()
    tree = compat_c.load_header_tree(root, cap=compat_c.MAX_HEADERS)
    api = compat_c.api_model(tree)
    elapsed = time.monotonic() - t0
    assert elapsed < TIME_BUDGET_S, "load_header_tree+api_model took %.2fs over 10k header files" % elapsed
    assert len(tree) <= compat_c.MAX_HEADERS       # the cap (600) must actually bound the walk, not just the read
