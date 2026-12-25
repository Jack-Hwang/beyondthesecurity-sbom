"""BTS-SBOM - SBOM, open-source license and vulnerability analysis, approved patching, legacy-architecture
analysis, EXAONE-assisted proposals and a grounded RAG chatbot, across regulated industries.

Pure standard library; the SBOM/OSV core is the ``bts_sbom`` package.
"""
import sys as _sys

# ``python -m`` puts the working folder first on the import path. That folder can be the project being analysed, which
# is read and never executed: a module it ships (json.py, ...) must not be imported in place of ours or the standard one.
if _sys.argv[:1] == ["-m"] and any(a.startswith(("bts_sbom", "-mbts_sbom")) for a in getattr(_sys, "orig_argv", [])[1:]):
    import os as _os                                  # loaded by the interpreter's start-up, so not from that folder
    if _sys.path and _sys.path[0] in ("", _os.getcwd()):
        _sys.path[0] = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))


def _read_version():
    """The distribution version lives in bts_sbom/_version.py (read as text: importing bts_sbom here would bypass the
    BTS_SBOM_PATH core pin that engine.py applies later). Falls back to the installed metadata."""
    import os
    import re
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        with open(os.path.join(here, "bts_sbom", "_version.py"), "r", encoding="utf-8") as fh:
            m = re.search(r'__version__\s*=\s*"([^"]+)"', fh.read())
        if m:
            return m.group(1)
    except OSError:
        pass
    try:
        from importlib.metadata import version
        return version("bts-sbom")
    except Exception:
        return "0+unknown"


__version__ = _read_version()
