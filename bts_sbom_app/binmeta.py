"""Embedded build metadata read straight out of an executable's bytes - no 200 KB text-scan cap, no disk
sibling file required: the binary IS the source of truth.

What this module decodes, directly from an in-memory ELF / PE / Mach-O image:
  * Go build info (the linker's ``\\xff Go buildinf:`` marker): the modern (1.18+) inline-string layout is
    decoded with the same uvarint + length-prefixed-string algorithm the Go toolchain itself writes (proven
    against a real 41.8 MB Go binary, see tests). The legacy pre-1.18 pointer-based layout is a documented
    gap - it would need a real loader to resolve the pointers, so it is named as unsupported, never guessed.
    A ``dep`` line that is immediately followed by a ``=>`` replacement line is reported under the
    REPLACEMENT path and version, per ``go.mod`` replace semantics. The standard library itself becomes its
    own package: ``name="stdlib"``, ``version`` WITHOUT the leading ``"go"`` (OSV's Go advisory database
    answers a plain ``"go1.21.0"``-shaped string wrongly). A ``(devel)`` main module has no queryable
    version and is named in ``errors`` rather than emitted as a package.
  * cargo-auditable's ``.dep-v0`` ELF/PE section: zlib-inflated (bounded) then JSON-decoded per the
    documented schema. Only ``kind != "build"`` packages are shipped code and are returned; build-only
    dependencies (compiled for the build script, never linked into the binary) are excluded. A package's
    relationship is ``direct`` when the root (the crate being built) lists it in its own dependency indices,
    ``transitive`` otherwise, ``unknown`` when the root package cannot be identified at all.

Everything here is read-only and bounded: no file is opened, no subprocess is run, and every parse step is
wrapped so a hostile or truncated image degrades to a named gap in ``errors``, never an exception - a corrupt
binary in a batch must not sink the scan it is part of.
"""
from __future__ import annotations

import json
import struct
import urllib.parse
import zlib
from typing import Any, Dict, List, Optional, Tuple

MAX_BINARY_BYTES = 200 * 1024 * 1024          # no binary below this is skipped for its size (AC-1465)

_MACHO_THIN = {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"}
_MACHO_FAT = {b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}

_MAX_SECTIONS = 10_000
_MAX_STRTAB_BYTES = 5_000_000

_GO_MAGIC = b"\xff Go buildinf:"
_GO_MAX_VER_BYTES = 1_000
_GO_MAX_MOD_BYTES = 50_000_000

_DEPV0_MAX_SECTION_BYTES = 50_000_000
_DEPV0_MAX_DECOMPRESSED_BYTES = 50_000_000


def is_candidate(head: bytes) -> bool:
    """True when ``head`` (the first 64+ bytes of a file) carries an ELF, PE or Mach-O magic. Never raises."""
    try:
        if not head:
            return False
        if head[:4] == b"\x7fELF":
            return True
        if head[:2] == b"MZ" and len(head) >= 64:
            return True
        if head[:4] in _MACHO_THIN or head[:4] in _MACHO_FAT:
            return True
    except Exception:                          # noqa: BLE001 - a malformed head is "not a candidate", never a crash
        return False
    return False


# ============================================================================================ Go build info
def _uvarint(buf: bytes, i: int) -> Tuple[int, int]:
    x = shift = 0
    n = len(buf)
    while i < n and shift < 64:
        c = buf[i]
        i += 1
        x |= (c & 0x7F) << shift
        if c < 0x80:
            return x, i
        shift += 7
    raise ValueError("truncated or hostile uvarint")


def _decode_go_buildinfo(data: bytes) -> Optional[Tuple[str, str]]:
    """Best-effort decode of the FIRST decodable Go buildinfo marker: ``(toolchain_version, module_info_text)``,
    or ``None`` when no marker decodes (legacy pre-1.18 pointer layout, or every marker found is malformed)."""
    i, n = 0, len(data)
    while True:
        i = data.find(_GO_MAGIC, i)
        if i < 0 or i + 32 > n:
            return None
        flags = data[i + 15]
        if not (flags & 0x2):
            i += 1
            continue                            # pre-1.18 pointer-based layout at THIS marker: keep looking -
                                                  # an earlier decoy/legacy marker must not hide a later decodable one
        try:
            vlen, j = _uvarint(data, i + 32)
            if not (0 <= vlen <= _GO_MAX_VER_BYTES) or j + vlen > n:
                i += 1
                continue
            ver = data[j:j + vlen].decode("utf-8", "replace")
            j += vlen
            mlen, j = _uvarint(data, j)
            if not (0 <= mlen <= _GO_MAX_MOD_BYTES) or j + mlen > n:
                i += 1
                continue
            mod = data[j:j + mlen]
        except (ValueError, IndexError):
            i += 1
            continue
        if not (ver.startswith("go") or ver.startswith("devel")):
            i += 1
            continue
        if len(mod) >= 33 and mod[-17:-16] == b"\n":        # trailing hash footer around the module-info blob
            mod = mod[16:-16]
        return ver, mod.decode("utf-8", "replace")


def _golang_purl(name: str, version: str) -> str:
    return "pkg:golang/%s@%s" % (urllib.parse.quote(name, safe="/"), urllib.parse.quote(version, safe=""))


def _fill_go_packages(ver: str, mod_text: str, packages: List[Dict[str, Any]], errors: List[str]) -> None:
    pending: Optional[Tuple[bool, str, str]] = None                 # (is_main_module, name, version)

    def flush() -> None:
        nonlocal pending
        if pending is None:
            return
        is_main, name, version = pending
        pending = None
        if not name:
            return
        if is_main:
            if not version or version == "(devel)":
                errors.append("main module %s has version %r: not a queryable package, omitted" % (name, version or "(devel)"))
                return
            rel = "direct"
        else:
            if not version:
                # a replace directive onto a local filesystem path (common in monorepos) leaves no version -
                # named as a gap, never silently dropped, so a replaced dependency is not mistaken for absent
                errors.append("dependency %s has no version (local-path replace?): not a queryable package, omitted" % name)
                return
            rel = "unknown"             # the buildinfo module list does not mark a dep direct vs transitive
        packages.append({"ecosystem": "golang", "name": name, "version": version,
                         "purl": _golang_purl(name, version), "relationship": rel})

    for line in mod_text.split("\n"):
        if not line:
            continue
        parts = line.split("\t")
        tag = parts[0]
        if tag == "mod" and len(parts) >= 3:
            flush()
            pending = (True, parts[1], parts[2])
        elif tag == "dep" and len(parts) >= 3:
            flush()
            pending = (False, parts[1], parts[2])
        elif tag == "=>" and pending is not None and len(parts) >= 2:
            is_main, _old_name, _old_version = pending
            pending = (is_main, parts[1], parts[2] if len(parts) >= 3 else "")
        else:
            flush()
    flush()

    if ver.startswith("go"):
        stdlib_version = ver[2:]
        if stdlib_version:
            packages.append({"ecosystem": "golang", "name": "stdlib", "version": stdlib_version,
                             "purl": _golang_purl("stdlib", stdlib_version), "relationship": "direct"})
        else:
            errors.append("Go toolchain version string %r has no version after the \"go\" prefix" % ver)
    else:
        errors.append("Go toolchain version is %r: standard-library version unknown" % ver)


# =========================================================================================== section tables
def _elf_sections_in_memory(data: bytes) -> Dict[str, Tuple[int, int]]:
    """``{section_name: (file_offset, file_size)}`` read directly from an in-memory ELF image. Never raises."""
    try:
        if len(data) < 64 or data[:4] != b"\x7fELF":
            return {}
        ei_class, ei_data = data[4], data[5]
        if ei_class not in (1, 2) or ei_data not in (1, 2):
            return {}
        endian = "<" if ei_data == 1 else ">"
        is64 = ei_class == 2
        if is64:
            fields = struct.unpack_from(endian + "HHIQQQIHHHHHH", data, 16)
        else:
            fields = struct.unpack_from(endian + "HHIIIIIHHHHHH", data, 16)
        (_type, _machine, _ver, _entry, _phoff, shoff, _flags, _ehsize, _phentsize, _phnum,
         shentsize, shnum, shstrndx) = fields
        shnum = min(shnum, _MAX_SECTIONS)
        fmt = (endian + "IIQQQQIIQQ") if is64 else (endian + "IIIIIIIIII")
        want = struct.calcsize(fmt)
        if shentsize < want or shoff <= 0 or shnum <= 0 or shoff + shentsize * shnum > len(data):
            return {}
        entries: List[Tuple[int, int, int]] = []
        for idx in range(shnum):
            base = shoff + idx * shentsize
            chunk = data[base:base + want]
            if len(chunk) < want:
                break
            name_off, _typ, _flg, _addr, offset, size = struct.unpack(fmt, chunk)[:6]
            entries.append((name_off, offset, size))
        if not (0 <= shstrndx < len(entries)):
            return {}
        _n, strtab_off, strtab_size = entries[shstrndx]
        if not (0 < strtab_size <= _MAX_STRTAB_BYTES) or strtab_off + strtab_size > len(data):
            return {}
        strtab = data[strtab_off:strtab_off + strtab_size]
        out: Dict[str, Tuple[int, int]] = {}
        for name_off, offset, size in entries:
            if 0 <= name_off < len(strtab):
                end = strtab.find(b"\x00", name_off)
                name = strtab[name_off:end if end != -1 else len(strtab)].decode("utf-8", "replace")
                if name and name not in out:
                    out[name] = (offset, size)
        return out
    except (struct.error, IndexError, ValueError, OverflowError):
        return {}


def _pe_sections_in_memory(data: bytes) -> Dict[str, Tuple[int, int]]:
    """``{section_name: (file_offset, file_size)}`` read directly from an in-memory PE image. Never raises."""
    try:
        if len(data) < 0x40 or data[:2] != b"MZ":
            return {}
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew <= 0 or e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return {}
        coff = e_lfanew + 4
        _machine, nsec, _ts, _symtab, _nsyms, opt_size, _ch = struct.unpack_from("<HHIIIHH", data, coff)
        nsec = min(nsec, _MAX_SECTIONS)
        sec_off = coff + 20 + opt_size
        out: Dict[str, Tuple[int, int]] = {}
        for idx in range(nsec):
            base = sec_off + idx * 40
            if base + 40 > len(data):
                break
            raw_name = data[base:base + 8]
            size_of_raw, ptr_to_raw = struct.unpack_from("<II", data, base + 16)
            name = raw_name.split(b"\x00", 1)[0].decode("ascii", "replace")
            if name and name not in out:
                out[name] = (ptr_to_raw, size_of_raw)
        return out
    except (struct.error, IndexError, ValueError, OverflowError):
        return {}


def _rust_section(data: bytes) -> Optional[Tuple[int, int]]:
    """``(offset, size)`` of a section literally named ``.dep-v0`` in the ELF/PE section table, or ``None``
    when the image is not ELF/PE or carries no such section. Bounds are NOT validated here."""
    try:
        if data[:4] == b"\x7fELF":
            secs = _elf_sections_in_memory(data)
        elif data[:2] == b"MZ":
            secs = _pe_sections_in_memory(data)
        else:
            return None
    except Exception:                           # noqa: BLE001
        return None
    return secs.get(".dep-v0")


def _cargo_purl(name: str, version: str) -> str:
    purl = "pkg:cargo/%s" % urllib.parse.quote(name, safe="")
    if version:
        purl += "@%s" % urllib.parse.quote(version, safe="")
    return purl


def _fill_rust_packages(raw: bytes, packages: List[Dict[str, Any]], errors: List[str]) -> None:
    try:
        plain = zlib.decompressobj().decompress(raw, _DEPV0_MAX_DECOMPRESSED_BYTES)
    except zlib.error as exc:
        errors.append("cargo-auditable .dep-v0 section found but zlib-inflate failed (%s)" % exc)
        return
    try:
        doc = json.loads(plain.decode("utf-8", "replace"))
    except ValueError as exc:
        errors.append("cargo-auditable .dep-v0 section found but JSON decode failed (%s)" % exc)
        return
    pkgs = doc.get("packages") if isinstance(doc, dict) else None
    if not isinstance(pkgs, list):
        errors.append("cargo-auditable .dep-v0 JSON has no \"packages\" list, skipped")
        return
    root_idx = next((i for i, p in enumerate(pkgs) if isinstance(p, dict) and p.get("root") is True), None)
    root_direct: set = set()
    if root_idx is not None:
        deps = pkgs[root_idx].get("dependencies")
        if isinstance(deps, list):
            root_direct = {d for d in deps if isinstance(d, int)}
    else:
        errors.append("cargo-auditable packages list has no root package: direct/transitive is unknown for all of it")
    for idx, p in enumerate(pkgs):
        if not isinstance(p, dict) or p.get("root") is True:
            continue                            # the crate being built itself, not a shipped dependency
        if p.get("kind") == "build":
            continue                            # build-only: compiled for the build script, never linked in
        name, version = str(p.get("name") or ""), str(p.get("version") or "")
        if not name:
            continue
        rel = "unknown" if root_idx is None else ("direct" if idx in root_direct else "transitive")
        packages.append({"ecosystem": "cargo", "name": name, "version": version,
                         "purl": _cargo_purl(name, version), "relationship": rel})


# ========================================================================================================= public
def packages_from_bytes(data: bytes, path: str = "") -> Dict[str, Any]:
    """Decode embedded build/dependency metadata straight out of ``data`` (an ELF/PE/Mach-O image, or any
    bytes - this never assumes ``is_candidate`` was checked first). Returns
    ``{"kind": "" | "go" | "rust", "packages": [...], "errors": [...]}``; never raises, every read bounded."""
    out: Dict[str, Any] = {"kind": "", "packages": [], "errors": []}

    def note(msg: str) -> None:
        out["errors"].append(("%s: " % path if path else "") + msg)

    try:
        if not data:
            return out
        if len(data) > MAX_BINARY_BYTES:
            data = data[:MAX_BINARY_BYTES]

        if _GO_MAGIC in data:
            out["kind"] = "go"
            try:
                decoded = _decode_go_buildinfo(data)
            except Exception as exc:            # noqa: BLE001 - a hostile/truncated image must not crash the caller
                decoded = None
                note("Go build info: unexpected error while decoding (%s)" % type(exc).__name__)
            if decoded is None:
                if not out["errors"]:
                    note("Go build info marker found but could not be decoded (legacy pre-1.18 pointer-based "
                         "layout, or a malformed/truncated blob) - module list unavailable")
            else:
                ver, mod_text = decoded
                try:
                    _fill_go_packages(ver, mod_text, out["packages"], out["errors"])
                except Exception as exc:        # noqa: BLE001
                    note("Go build info: could not be parsed into packages (%s)" % type(exc).__name__)
            return out

        sec = _rust_section(data)
        if sec is not None:
            out["kind"] = "rust"
            offset, size = sec
            if size <= 0 or size > _DEPV0_MAX_SECTION_BYTES or offset < 0 or offset + size > len(data):
                note(".dep-v0 section found but its offset/size is invalid or exceeds bounds, skipped")
                return out
            try:
                _fill_rust_packages(data[offset:offset + size], out["packages"], out["errors"])
            except Exception as exc:            # noqa: BLE001
                note("cargo-auditable: unexpected error while decoding (%s)" % type(exc).__name__)
            return out

        if data[:4] in _MACHO_THIN or data[:4] in _MACHO_FAT:
            # cargo-auditable also ships on Mach-O (a __DATA,__dep_v0 section) - this module only locates
            # .dep-v0 in ELF/PE section tables, so a Mach-O Rust binary's dependencies are a NAMED gap here,
            # never a silent "nothing embedded" (the same emptiness a binary that truly carries nothing would show)
            note("Mach-O image: cargo-auditable dependency metadata (a __DATA,__dep_v0 section) is not decoded "
                 "by this module - unsupported container, not evidence of a clean binary")
            return out
    except Exception as exc:                    # noqa: BLE001 - the hard "never raises" guarantee
        return {"kind": "", "packages": [], "errors": ["binmeta: unexpected error (%s)" % type(exc).__name__]}
    return out


__all__ = ["MAX_BINARY_BYTES", "is_candidate", "packages_from_bytes"]
