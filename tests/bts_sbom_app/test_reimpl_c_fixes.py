"""Regressions from the 10-repo supply-chain deep dive (2026-11-29): the C lane shipped three defects the
zlib untgz component exposed - (1) the clean-room interface captured a program's main() as API, so the
generated contract test's own main collided at compile; (2) zlib's zconf.h is build-generated and absent
from the git tree, leaving z_off64_t undefined in the self-contained header; (3) a RELATIVE --out made the
compiler's work-dir cwd double-nest the source paths, fatal-errored on 'No such file'.
AC: BSA-AC-1282 (the spec line this suite always implemented, registered 2026-12-26)."""
from __future__ import annotations

import os
from typing import Any

from bts_sbom_app import reimpl_c


MAIN_ORIG = _MAIN = '''
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/** resolve the archive name by trying the known suffixes */
char *TGZfname(const char *arcname)
{
    static char buffer[1024];
    strcpy(buffer, arcname);
    return buffer;
}

struct gzFile_s { unsigned have; unsigned char *next; z_off64_t pos; };
typedef struct gzFile_s *gzFile;

/** open a stream - its DEFINED body keeps gzFile_s (and zlib's large-file offset type) in the model */
gzFile gzopen(const char *path, const char *mode)
{
    (void)path; (void)mode;
    return (gzFile)0;
}

int main(int argc, char **argv)
{
    return argc > 1 ? 0 : 1;
}
'''


def test_main_is_excluded_and_zlib_offsets_are_defined(tmp_path):
    """AC: BSA-AC-1292. The entry point belongs to the harness, not the API: render_header must not declare
    main, and zlib's build-generated offset typedefs must be defined by the fallback when zconf.h is absent
    from the tree (as it is in every upstream git clone)."""
    src = tmp_path / "untgz.c"
    src.write_text(MAIN_ORIG, encoding="utf-8")
    iface = reimpl_c.extract_interface_c(str(tmp_path), "untgz.c")
    names = [f["name"] for f in iface["functions"]]
    assert "main" not in names and "TGZfname" in names                   # main excluded, real API kept
    hdr = reimpl_c.render_header(iface)
    assert "int main" not in hdr and "char * TGZfname" in hdr
    assert "typedef int64_t z_off64_t;" in hdr                           # the zconf.h fallback defines the offset type


def test_a_relative_out_dir_compiles_like_an_absolute_one(tmp_path, monkeypatch):
    """AC: BSA-AC-1292"""
    header = ('#ifndef M_CRC_H\n#define M_CRC_H\n#include <stddef.h>\n'
              'unsigned int my_crc8(unsigned int crc, const unsigned char *buf, int len);\n#endif\n')
    body = ('unsigned int my_crc8(unsigned int crc, const unsigned char *buf, int len)\n'
            '{\n    for (int i = 0; i < len; i++) crc = (crc << 3) ^ buf[i];\n    return crc;\n}\n')
    root = tmp_path / "proj"
    (root / "src").mkdir(parents=True)
    (root / "include" / "mylib").mkdir(parents=True)
    (root / "include" / "mylib" / "crc.h").write_text(header, encoding="utf-8")
    (root / "src" / "mycrc.c").write_text(body, encoding="utf-8")
    out = "rel_out_dir"                                                  # RELATIVE --out, cwd = the repo root
    monkeypatch.chdir(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    events: list = []
    r = reimpl_c.run(str(root), "src/mycrc.c", out, client=None, attempts=1,
                     publish_dest=str(tmp_path / "pub"), progress=lambda e: events.append(e["event"]))
    assert r["compile"]["ok"] is True                                    # the compile+link+run chain WORKED with the relative out
    assert r["verdict"] in ("ok", "compatibility_failed"), r.get("reason")  # scaffold vs oracle behaviour is the honest verdict
    assert os.path.isdir(os.path.join(out, "work"))                      # the relative out landed under cwd
    assert "tests_running" in events and "copy_gate" in events
