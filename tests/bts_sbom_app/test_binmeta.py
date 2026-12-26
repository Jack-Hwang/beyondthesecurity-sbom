"""bts_sbom_app.binmeta: embedded Go build info / cargo-auditable metadata read straight out of an
executable's own bytes, with no 200 KB text-scan cap and no sibling file on disk. AC: BSA-AC-1465."""
from __future__ import annotations

import json
import struct
import zlib

import pytest

from bts_sbom_app import binmeta


# ------------------------------------------------------------------------------------------------ fixture builders
def _uvarint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _go_buildinfo(ver: str, mod_text: str) -> bytes:
    """A minimal, structurally-correct Go 1.18+ (inline-string) buildinfo blob: 32-byte header (magic +
    ptrsize + flags, the rest reserved/zero) followed by two uvarint length-prefixed strings."""
    header = bytearray(32)
    header[0:14] = b"\xff Go buildinf:"
    header[14] = 8                   # ptrSize - irrelevant to the new (inline-string) layout
    header[15] = 0x02                # flags bit 0x2: modern inline-string layout
    mod_bytes = mod_text.encode("utf-8")
    payload = _uvarint(len(ver)) + ver.encode("ascii") + _uvarint(len(mod_bytes)) + mod_bytes
    return bytes(header) + payload


def _pe_head(n: int = 64) -> bytes:
    return b"MZ" + b"\x00" * (n - 2)


def _elf_with_depv0(packages: list) -> bytes:
    """A minimal ELF64 image carrying one section literally named ``.dep-v0`` whose content is a
    zlib-deflated cargo-auditable ``{"packages": [...]}`` document."""
    dep_json = json.dumps({"packages": packages}).encode()
    comp = zlib.compressobj()
    depv0 = comp.compress(dep_json) + comp.flush()

    strtab = b"\x00.dep-v0\x00.shstrtab\x00"
    dep_name_off = strtab.index(b".dep-v0")
    shstr_name_off = strtab.index(b".shstrtab")

    eh = bytearray(64)
    eh[0:4] = b"\x7fELF"
    eh[4], eh[5] = 2, 1                           # 64-bit, little-endian
    e_shoff = 64
    struct.pack_into("<Q", eh, 0x28, e_shoff)
    struct.pack_into("<H", eh, 0x3A, 64)           # e_shentsize
    struct.pack_into("<H", eh, 0x3C, 3)            # e_shnum: null + .dep-v0 + .shstrtab
    struct.pack_into("<H", eh, 0x3E, 2)            # e_shstrndx

    sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    depv0_off = e_shoff + 64 * 3
    sh_depv0 = struct.pack("<IIQQQQIIQQ", dep_name_off, 1, 0, 0, depv0_off, len(depv0), 0, 0, 0, 0)
    strtab_off = depv0_off + len(depv0)
    sh_strtab = struct.pack("<IIQQQQIIQQ", shstr_name_off, 3, 0, 0, strtab_off, len(strtab), 0, 0, 0, 0)
    return bytes(eh) + sh_null + sh_depv0 + sh_strtab + depv0 + strtab


# ------------------------------------------------------------------------------------------------------- tests
def test_is_candidate_recognises_elf_pe_macho_and_rejects_junk():
    """AC: BSA-AC-1465"""
    assert binmeta.is_candidate(b"\x7fELF" + b"\x00" * 60) is True
    assert binmeta.is_candidate(_pe_head()) is True
    assert binmeta.is_candidate(b"MZ") is False                      # PE needs the first 64 bytes, not just the magic
    assert binmeta.is_candidate(b"\xfe\xed\xfa\xce" + b"\x00" * 60) is True
    assert binmeta.is_candidate(b"\xca\xfe\xba\xbe" + b"\x00" * 60) is True
    assert binmeta.is_candidate(b"junk") is False
    assert binmeta.is_candidate(b"") is False


def test_go_buildinfo_deps_replacement_and_stdlib_purl_without_go_prefix():
    """AC: BSA-AC-1465 - a dep with a '=>' replacement line reports the replacement, and the standard
    library becomes its own queryable package named 'stdlib' with the version WITHOUT the leading 'go'."""
    mod = "\n".join([
        "path\texample.com/app/cmd/app",
        "mod\texample.com/app\tv1.2.3\th1:aaaa=",
        "dep\texample.com/original\tv1.0.0\th1:bbbb=",
        "=>\texample.com/replacement\tv1.0.1\th1:cccc=",
        "dep\texample.com/plain\tv0.9.0\th1:dddd=",
        "build\t-compiler=gc",
    ])
    data = _go_buildinfo("go1.21.5", mod)
    r = binmeta.packages_from_bytes(data, path="app.bin")
    assert r["kind"] == "go" and r["errors"] == []
    by_name = {p["name"]: p for p in r["packages"]}
    assert "example.com/original" not in by_name                     # the replaced dep must not appear under its old name
    rep = by_name["example.com/replacement"]
    assert rep["version"] == "v1.0.1" and rep["ecosystem"] == "golang" and rep["relationship"] == "unknown"
    assert rep["purl"] == "pkg:golang/example.com/replacement@v1.0.1"
    assert by_name["example.com/plain"]["version"] == "v0.9.0"
    main = by_name["example.com/app"]
    assert main["version"] == "v1.2.3" and main["relationship"] == "direct"
    stdlib = by_name["stdlib"]
    assert stdlib["version"] == "1.21.5" and stdlib["ecosystem"] == "golang"                     # no leading "go"
    assert stdlib["purl"] == "pkg:golang/stdlib@1.21.5"


def test_go_buildinfo_devel_main_module_is_not_a_queryable_package():
    """AC: BSA-AC-1465 - a "(devel)" main module has no queryable version: omitted from packages, named in errors."""
    mod = "\n".join(["path\texample.com/app/cmd/app", "mod\texample.com/app\t(devel)\t",
                     "dep\texample.com/plain\tv0.9.0\th1:dddd="])
    data = _go_buildinfo("go1.21.5", mod)
    r = binmeta.packages_from_bytes(data)
    names = {p["name"] for p in r["packages"]}
    assert "example.com/app" not in names
    assert any("devel" in e for e in r["errors"])
    assert "example.com/plain" in names and "stdlib" in names


def test_go_buildinfo_legacy_pointer_layout_is_a_named_gap_not_a_guess():
    """AC: BSA-AC-1465 - the pre-1.18 pointer-based layout is not decoded; it must be named, not silently empty."""
    header = bytearray(32)
    header[0:14] = b"\xff Go buildinf:"
    header[14] = 8
    header[15] = 0x00                       # legacy pointer-based layout: flags bit 0x2 is NOT set
    data = bytes(header) + b"\x00" * 16
    r = binmeta.packages_from_bytes(data, path="legacy.bin")
    assert r["kind"] == "go" and r["packages"] == []
    assert r["errors"] and "legacy.bin" in r["errors"][0] and "pointer" in r["errors"][0]


def test_go_buildinfo_decoy_legacy_marker_does_not_hide_a_later_decodable_one():
    """AC: BSA-AC-1465 - an earlier byte sequence that happens to match the Go magic but carries the legacy
    (pre-1.18) flag must not abort the whole scan: a REAL, decodable modern marker further in the same image
    is still found and decoded. A single decoy must never turn a Go binary's real dependencies into a false
    "could not be decoded" gap."""
    decoy = bytearray(32)
    decoy[0:14] = b"\xff Go buildinf:"
    decoy[15] = 0x00                                  # legacy layout flag: NOT the modern inline-string bit
    mod = "\n".join(["path\texample.com/app/cmd/app", "mod\texample.com/app\tv1.2.3\th1:aaaa=",
                     "dep\texample.com/real\tv2.0.0\th1:bbbb="])
    real_marker = _go_buildinfo("go1.21.5", mod)
    data = bytes(decoy) + b"\x00" * 64 + real_marker
    r = binmeta.packages_from_bytes(data, path="decoy.bin")
    assert r["kind"] == "go" and r["errors"] == []
    by_name = {p["name"]: p for p in r["packages"]}
    assert by_name["example.com/real"]["version"] == "v2.0.0"
    assert by_name["example.com/app"]["version"] == "v1.2.3"
    assert by_name["stdlib"]["version"] == "1.21.5"


def test_go_buildinfo_dependency_replaced_onto_local_path_has_no_version_and_is_a_named_gap():
    """AC: BSA-AC-1465 - a ``replace`` directive onto a local filesystem path (common in monorepos) leaves the
    dependency with no version in the buildinfo module list. It must be a NAMED gap in ``errors``, never a
    silent 0 - a replaced dependency must not read the same as one that was never there."""
    mod = "\n".join(["path\texample.com/app/cmd/app", "mod\texample.com/app\tv1.2.3\th1:aaaa=",
                     "dep\texample.com/original\tv1.0.0\th1:bbbb=",
                     "=>\t../local/fork",                                # local replace: path only, no version
                     "dep\texample.com/plain\tv0.9.0\th1:cccc="])
    data = _go_buildinfo("go1.21.5", mod)
    r = binmeta.packages_from_bytes(data, path="app.bin")
    names = {p["name"] for p in r["packages"]}
    assert "../local/fork" not in names and "example.com/original" not in names
    assert "example.com/plain" in names and "example.com/app" in names
    assert any("../local/fork" in e and "no version" in e for e in r["errors"])


def test_cargo_auditable_build_only_deps_excluded_and_relationship_derived_from_root():
    """AC: BSA-AC-1465 - only runtime (non-"build") deps are shipped; direct/transitive comes from the root's own list."""
    packages = [
        {"name": "mytool", "version": "0.1.0", "root": True, "dependencies": [1, 2]},
        {"name": "serde", "version": "1.0.200", "dependencies": []},
        {"name": "rand", "version": "0.8.5", "dependencies": [3]},
        {"name": "cc", "version": "1.0.0", "kind": "build", "dependencies": []},
        {"name": "rand_core", "version": "0.6.4", "dependencies": []},
    ]
    data = _elf_with_depv0(packages)
    r = binmeta.packages_from_bytes(data, path="mytool.elf")
    assert r["kind"] == "rust" and r["errors"] == []
    by_name = {p["name"]: p for p in r["packages"]}
    assert "mytool" not in by_name                                   # the root crate itself is not a dependency
    assert "cc" not in by_name                                       # build-only: never shipped
    assert by_name["serde"]["relationship"] == "direct" and by_name["serde"]["ecosystem"] == "cargo"
    assert by_name["serde"]["purl"] == "pkg:cargo/serde@1.0.200"
    assert by_name["rand"]["relationship"] == "direct"
    assert by_name["rand_core"]["relationship"] == "transitive"


def test_cargo_auditable_section_present_but_undecodable_is_named_not_silent():
    """AC: BSA-AC-1465 - a .dep-v0 section that fails to zlib-inflate is a named gap, kind is still "rust"."""
    eh = bytearray(64)
    eh[0:4] = b"\x7fELF"
    eh[4], eh[5] = 2, 1
    e_shoff = 64
    struct.pack_into("<Q", eh, 0x28, e_shoff)
    struct.pack_into("<H", eh, 0x3A, 64)
    struct.pack_into("<H", eh, 0x3C, 3)
    struct.pack_into("<H", eh, 0x3E, 2)
    strtab = b"\x00.dep-v0\x00.shstrtab\x00"
    garbage = b"not-zlib-data" * 4
    sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    depv0_off = e_shoff + 64 * 3
    sh_depv0 = struct.pack("<IIQQQQIIQQ", 1, 1, 0, 0, depv0_off, len(garbage), 0, 0, 0, 0)
    strtab_off = depv0_off + len(garbage)
    sh_strtab = struct.pack("<IIQQQQIIQQ", strtab.index(b".shstrtab"), 3, 0, 0, strtab_off, len(strtab), 0, 0, 0, 0)
    data = bytes(eh) + sh_null + sh_depv0 + sh_strtab + garbage + strtab
    r = binmeta.packages_from_bytes(data)
    assert r["kind"] == "rust" and r["packages"] == [] and r["errors"]


@pytest.mark.parametrize("head", [b"", b"\x00" * 3, b"junk" * 500, b"\x7fELF", b"MZ" + b"\xff" * 10,
                                   b"\xff Go buildinf:" + b"\x00" * 5])
def test_packages_from_bytes_never_raises_on_hostile_or_truncated_input(head):
    """AC: BSA-AC-1465 - every read is bounded; a hostile/truncated image degrades to a gap, never an exception."""
    r = binmeta.packages_from_bytes(head, path="x")
    assert set(r) == {"kind", "packages", "errors"}


def test_max_binary_bytes_is_200_mib_and_oversize_input_is_truncated_not_rejected():
    """AC: BSA-AC-1465 - 200 MiB is the documented cap; data over it is bounded, never raises."""
    assert binmeta.MAX_BINARY_BYTES == 200 * 1024 * 1024
    huge = b"\x00" * (binmeta.MAX_BINARY_BYTES + 1000)
    r = binmeta.packages_from_bytes(huge)
    assert r == {"kind": "", "packages": [], "errors": []}
