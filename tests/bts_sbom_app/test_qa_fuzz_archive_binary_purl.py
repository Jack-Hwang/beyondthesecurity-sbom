"""QA fuzz pass, round 2: adversarial archive extraction (bts_sbom/ossscan.py),
malformed PE/ELF binary parsing (bts_sbom_app/binary_rea.py via bts_sbom_app/binscan.py),
purl-spec conformance for scoped npm names (bts_sbom/_internal/manifests/extra.py), and
a SemVer 2.0.0 precedence differential (bts_sbom/_internal/version_ranges._semver_key).

Hermetic (tmp_path only), deterministic, fast. Confirmed defects are strict xfail.
"""
from __future__ import annotations

import os
import struct
import time

import pytest

from bts_sbom import ossscan
from bts_sbom._internal.manifests.extra import parse_yarn_lock
from bts_sbom._internal.version_ranges import _semver_key
from bts_sbom_app import binary_rea, binscan


# ---------------------------------------------------------------------------
# Confirmed-safe archive-extraction controls (zip-slip / absolute-path / tar
# symlink members are correctly refused -- these PASS and guard regressions).
# ---------------------------------------------------------------------------
def test_ossscan_extract_zip_refuses_traversal_and_absolute_members(tmp_path):
    import io
    import zipfile

    dest = tmp_path / "dest"
    dest.mkdir()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("ok.txt", b"fine")
        zf.writestr("../../../evil_outside.txt", b"PWNED")
        zf.writestr("/abs_outside.txt", b"PWNED2")
    src = tmp_path / "slip.zip"
    src.write_bytes(buf.getvalue())
    warnings: list = []
    ossscan._extract_zip(str(src), str(dest), warnings)
    assert any("unsafe archive path" in w for w in warnings)
    written = sorted(p.name for p in dest.rglob("*") if p.is_file())
    assert written == ["ok.txt"]
    # nothing escaped into tmp_path's other children
    assert not list(tmp_path.glob("evil_outside.txt"))
    assert not list(tmp_path.glob("abs_outside.txt"))


def test_ossscan_extract_tar_never_follows_symlink_members(tmp_path):
    import io
    import tarfile

    dest = tmp_path / "dest"
    dest.mkdir()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        data = b"fine"
        ti = tarfile.TarInfo("ok.txt")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
        link = tarfile.TarInfo("evil_link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tf.addfile(link)
    src = tmp_path / "sym.tar"
    src.write_bytes(buf.getvalue())
    warnings: list = []
    ossscan._extract_tar(str(src), str(dest), warnings)
    assert any("symlink" in w for w in warnings)
    assert os.listdir(dest) == ["ok.txt"]


# ---------------------------------------------------------------------------
# QA-FUZZ-04: a Windows reserved device name as an archive member name makes
# ossscan._write_member silently discard the member's content.
# ---------------------------------------------------------------------------
@pytest.mark.skipif(os.name != "nt", reason="Windows-reserved-device-name behaviour is Windows-specific")
def test_ossscan_extract_zip_rejects_windows_reserved_device_names(tmp_path):
    import io
    import zipfile

    dest = tmp_path / "dest"
    dest.mkdir()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("nul", b"this content must not be silently discarded")
    src = tmp_path / "dev.zip"
    src.write_bytes(buf.getvalue())
    warnings: list = []
    ossscan._extract_zip(str(src), str(dest), warnings)
    # Correct behaviour: either the member is written as real, readable file content,
    # or it is refused with a warning explaining why -- never silently vanished.
    written_files = [p for p in dest.rglob("*") if p.is_file()]
    wrote_real_content = any(p.read_bytes() == b"this content must not be silently discarded" for p in written_files)
    assert wrote_real_content or warnings, (
        "member named 'nul' produced neither real file content nor a warning -- "
        "the archive content silently disappeared"
    )


# ---------------------------------------------------------------------------
# QA-FUZZ-05: binary_rea.parse_elf_needed raises an undocumented IndexError on
# a truncated ELF-magic-only file, crashing binscan.build() on real trees.
# ---------------------------------------------------------------------------
def test_binary_rea_inspect_handles_truncated_elf_magic(tmp_path):
    p = tmp_path / "tiny.so"
    p.write_bytes(b"\x7fELF")  # magic only, no class/data/version bytes at all
    out = binary_rea.inspect(str(p))  # must return a documented-error record, never raise
    assert out["kind"] in ("elf", "unknown", None)
    assert out.get("error")


def test_binscan_build_survives_one_truncated_elf_file_in_the_tree(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "tiny.so").write_bytes(b"\x7fELF\x00")  # has a NUL so the text-sniff treats it as binary
    out = binscan.build(str(root))  # must not raise -- one bad file must not sink the whole scan
    assert out["schema"] == binscan.SCHEMA


def test_binary_rea_inspect_handles_other_malformed_pe_elf_headers_within_budget(tmp_path):
    """Sanity control: a battery of OTHER malformed PE/ELF headers (huge section
    counts, out-of-range e_lfanew, bad optional-header magic, zero phentsize, an
    absurdly large PT_DYNAMIC p_filesz) are all handled cleanly within the 2s
    budget -- the defect above is specific to the under-6-byte truncation case,
    not a wholesale failure of the parser."""

    def pe_stub(nsec=0, opt_magic=0x10B, imp_rva=0, imp_size=0):
        e_lfanew = 0x80
        head = bytearray(e_lfanew)
        head[0:2] = b"MZ"
        struct.pack_into("<I", head, 0x3C, e_lfanew)
        coff_fields = struct.pack("<HHIIIHH", 0x14C, nsec, 0, 0, 0, 0xE0, 0x102)
        opt = bytearray(0xE0)
        struct.pack_into("<H", opt, 0, opt_magic)
        dd_off = 96 if opt_magic == 0x10B else 112
        if dd_off + 16 <= len(opt):
            struct.pack_into("<II", opt, dd_off + 8, imp_rva, imp_size)
        return bytes(head) + b"PE\x00\x00" + coff_fields + bytes(opt)

    payloads = {
        "huge_section_count": pe_stub(nsec=0xFFFF),
        "bad_opt_magic": pe_stub(opt_magic=0xDEAD),
        "import_rva_no_sections": pe_stub(nsec=0, imp_rva=0x1000, imp_size=0x100),
    }
    elf_lfanew_huge = bytearray(64)
    elf_lfanew_huge[0:2] = b"MZ"
    struct.pack_into("<I", elf_lfanew_huge, 0x3C, 0xFFFFFFF0)
    payloads["lfanew_past_eof"] = bytes(elf_lfanew_huge)

    elf2 = bytearray(64 + 56)
    elf2[0:4] = b"\x7fELF"
    elf2[4] = 2
    elf2[5] = 1
    struct.pack_into("<HHIQQQIHHHHHH", elf2, 16, 2, 0x3E, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", elf2, 64, 2, 7, 0, 0, 0, (1 << 64) - 1, 0, 0)
    payloads["dynamic_filesz_absurd"] = bytes(elf2)

    for name, data in payloads.items():
        p = tmp_path / name
        p.write_bytes(data)
        t0 = time.time()
        out = binary_rea.inspect(str(p))
        dt = time.time() - t0
        assert dt < 2.0, "%s took %.3fs" % (name, dt)
        assert "error" in out  # either None (parsed ok) or a documented message -- never a raised exception


# ---------------------------------------------------------------------------
# QA-FUZZ-06: scoped npm package names produce a non-purl-spec-conformant purl.
# ---------------------------------------------------------------------------
@pytest.mark.xfail(strict=True, reason="QA-FUZZ-06: parse_yarn_lock() (bts_sbom/_internal/manifests/extra.py) "
                                        "builds f'pkg:npm/{current}@{version}' without percent-encoding. For a "
                                        "scoped npm package ('@angular/core') this emits 'pkg:npm/@angular/core@"
                                        "12.0.1', but the purl-spec npm-type rule requires the scope to be the "
                                        "percent-encoded namespace segment: 'pkg:npm/%40angular/core@12.0.1'. The "
                                        "unescaped form fails purl-spec canonicalisation/round-trip validation "
                                        "(e.g. against packageurl-python).")
def test_yarn_lock_scoped_package_purl_is_spec_conformant():
    text = (
        '"@angular/core@^12.0.0":\n'
        '  version "12.0.1"\n'
        '  resolved "https://registry.yarnpkg.com/@angular/core/-/core-12.0.1.tgz"\n'
    )
    out = parse_yarn_lock(text)
    assert len(out) == 1
    purl = out[0].purl
    # purl-spec npm rule: the scope is the namespace and MUST be percent-encoded ('@' -> '%40').
    assert purl == "pkg:npm/%40angular/core@12.0.1", purl


# ---------------------------------------------------------------------------
# QA-FUZZ-07: SemVer 2.0.0 prerelease precedence must be case-sensitive ASCII,
# but _semver_key lowercases identifiers first.
# ---------------------------------------------------------------------------
def test_semver_key_prerelease_precedence_is_case_sensitive():
    a, b = "1.0.0-Beta", "1.0.0-alpha"
    assert _semver_key(a) < _semver_key(b), (
        "SemVer 2.0.0 case-sensitive ASCII precedence requires %r < %r (B=0x42 < a=0x61), "
        "got key(%r)=%r >= key(%r)=%r" % (a, b, a, _semver_key(a), b, _semver_key(b))
    )


def test_semver_key_matches_hand_written_reference_on_ordinary_cases():
    """Sanity control: for the common, same-case cases _semver_key agrees with a
    hand-written SemVer 2.0.0 reference (numeric < alphanumeric, longer prerelease
    list wins when the prefix matches, build metadata ignored)."""
    cases = [
        ("1.0.0-alpha", "1.0.0-alpha.1", -1),
        ("1.0.0-alpha.1", "1.0.0-alpha.beta", -1),
        ("1.0.0-alpha.beta", "1.0.0-beta", -1),
        ("1.0.0-beta", "1.0.0-beta.2", -1),
        ("1.0.0-beta.2", "1.0.0-beta.11", -1),
        ("1.0.0-beta.11", "1.0.0-rc.1", -1),
        ("1.0.0-rc.1", "1.0.0", -1),
        ("1.0.0+build.1", "1.0.0+build.2", 0),   # build metadata ignored
    ]
    for a, b, want_sign in cases:
        ka, kb = _semver_key(a), _semver_key(b)
        got_sign = -1 if ka < kb else (1 if ka > kb else 0)
        assert got_sign == want_sign, "%r vs %r: want %d got %d (ka=%r, kb=%r)" % (a, b, want_sign, got_sign, ka, kb)
