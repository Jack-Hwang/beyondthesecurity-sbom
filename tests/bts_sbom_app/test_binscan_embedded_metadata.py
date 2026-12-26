"""bts_sbom_app.binscan's embedded-build-metadata integration (binmeta): a binary found while walking a LOCAL
tree gets its Go/cargo-auditable dependencies decoded straight out of its own bytes, no 200 KB text-scan cap,
oversized binaries are counted and named, and a binmeta gap (e.g. an unsupported container) is surfaced on the
per-binary record rather than silently dropped. AC: BSA-AC-1465."""
from __future__ import annotations

import os

from bts_sbom_app import binmeta, binscan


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


def _go_elf(module: str, version: str, dep_name: str, dep_version: str, go_version: str = "go1.21.5") -> bytes:
    head = bytearray(32)
    head[0:14] = b"\xff Go buildinf:"
    head[15] = 0x02
    mod = "mod\t%s\t%s\th1:a=\ndep\t%s\t%s\th1:b=\n" % (module, version, dep_name, dep_version)
    payload = _uvarint(len(go_version)) + go_version.encode() + _uvarint(len(mod)) + mod.encode()
    return b"\x7fELF" + b"\x00" * 60 + bytes(head) + payload


def _by_file(c):
    return {b["file"]: b for b in c["binaries"]}


def test_go_binary_in_a_local_tree_becomes_a_queryable_golang_component(tmp_path):
    """AC: BSA-AC-1465 - a Go binary found by a plain directory walk gets its dependencies decoded and listed
    as SBOM components with exact versions and purls, "via embedded go build metadata"."""
    (tmp_path / "app_go").write_bytes(_go_elf("example.com/svc", "v1.0.0", "example.com/dep", "v2.0.0"))
    c = binscan.build(str(tmp_path))
    st = c["scanner_info"]["stats"]
    assert st["binaries_full_read"] == 1 and st["binaries_with_embedded_metadata"] == 1
    by_name = {comp["name"]: comp for comp in c["components"]}
    assert by_name["example.com/svc"]["version"] == "v1.0.0" and by_name["example.com/svc"]["ecosystem"] == "golang"
    assert by_name["example.com/dep"]["version"] == "v2.0.0"
    assert by_name["example.com/svc"]["purl"] == "pkg:golang/example.com/svc@v1.0.0"
    assert by_name["example.com/svc"]["via"] == "embedded go build metadata" and by_name["example.com/svc"]["from_file"] == "app_go"
    entry = _by_file(c)["app_go"]
    assert entry["binmeta"]["kind"] == "go" and entry["binmeta"]["errors"] == []
    assert "binaries over" in " ".join(c["honesty"])


def test_binary_just_over_the_200_mib_cap_is_skipped_and_named_not_silently_dropped(tmp_path):
    """AC: BSA-AC-1465 - no binary below 200 MiB is size-skipped, but one ABOVE it is excluded AND counted,
    never silently absent from both the binary list and the exclusion ledger."""
    p = tmp_path / "huge"
    with open(p, "wb") as fh:
        fh.write(b"\x7fELF" + b"\x00" * 60)
        fh.seek(binmeta.MAX_BINARY_BYTES + 1000)
        fh.write(b"\x00")
    c = binscan.build(str(tmp_path))
    assert c["scanner_info"]["stats"]["binaries_over_cap"] == 1
    assert "huge" in c["scanner_info"]["excluded"]["oversized"]
    assert c["scanner_info"]["stats"]["binaries"] == 0           # excluded before being counted as a scanned binary


def test_binary_at_exactly_the_cap_is_fully_read_not_skipped(tmp_path):
    """AC: BSA-AC-1465 - the cap is a ceiling binaries MAY reach, not one byte below it."""
    go_blob = _go_elf("example.com/exact", "v3.3.3", "example.com/dep2", "v4.4.4")
    pad = binmeta.MAX_BINARY_BYTES - len(go_blob)
    (tmp_path / "exact").write_bytes(go_blob + b"\x00" * pad)
    c = binscan.build(str(tmp_path))
    assert c["scanner_info"]["stats"]["binaries_over_cap"] == 0
    assert c["scanner_info"]["stats"]["binaries_full_read"] == 1
    names = {comp["name"] for comp in c["components"]}
    assert "example.com/exact" in names and "example.com/dep2" in names


def test_mach_o_binary_without_go_markers_gets_a_named_binmeta_gap(tmp_path):
    """AC: BSA-AC-1465 - cargo-auditable also ships on Mach-O, a container this module does not decode; that
    is a NAMED gap on the binary's own record, never indistinguishable from "nothing embedded"."""
    (tmp_path / "app_macho").write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 200)
    c = binscan.build(str(tmp_path))
    entry = _by_file(c)["app_macho"]
    assert entry["binmeta"]["kind"] == "" and entry["binmeta"]["packages"] == []
    assert any("Mach-O" in e and "not decoded" in e for e in entry["binmeta"]["errors"])


def test_plain_text_and_non_candidate_files_carry_no_binmeta_key(tmp_path):
    """AC: BSA-AC-1465 - a binary with no embedded metadata and no gap carries no "binmeta" key at all, and a
    plain text file is excluded before binmeta ever looks at it."""
    (tmp_path / "notes.txt").write_text("hello world, nothing binary here\n", encoding="utf-8")
    (tmp_path / "plain_elf").write_bytes(b"\x7fELF" + b"\x00" * 200)       # a real format, but no Go/.dep-v0 markers
    c = binscan.build(str(tmp_path))
    assert "notes.txt" in c["scanner_info"]["excluded"]["text"]
    entry = _by_file(c)["plain_elf"]
    assert "binmeta" not in entry
