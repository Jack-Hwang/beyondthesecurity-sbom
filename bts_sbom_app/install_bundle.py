"""The customer install bundle (S2): one command turns this tool into a portable folder a client
can drop into an air-gapped network - the two stdlib-only package trees, the tool's own SBOM
(the dependency-0 proof), the air-gap run guide with the OSV cache seeding recipe, and a
SHA256SUMS ledger over every bundled file. Nothing is built or downloaded: a zero-dependency
tool ships as plain source, so the copy is the install.
AC: BSA-AC-1433.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import shutil
from typing import Any, Dict, List, Optional

_PKG_DIRS = ("bts_sbom", "bts_sbom_app")
_SKIP_DIRS = {"__pycache__", ".git", ".claude", "evidence", ".pytest_cache"}
_SKIP_EXT = (".pyc", ".pyo")


def _repo_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _copy_source(source_root: str, bundle: str) -> List[str]:
    """Copy the two package trees as plain source; returns the copied relative paths."""
    copied: List[str] = []
    for pkg in _PKG_DIRS:
        src = os.path.join(source_root, pkg)
        if not os.path.isdir(src):
            continue
        for dp, dns, fns in os.walk(src):
            dns[:] = sorted(d for d in dns if d not in _SKIP_DIRS)
            rel_dp = os.path.relpath(dp, source_root)
            for fn in sorted(fns):
                if fn.endswith(_SKIP_EXT) or fn.endswith("_disabled_bak"):
                    continue
                rel = os.path.join(rel_dp, fn)
                dst = os.path.join(bundle, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copyfile(os.path.join(dp, fn), dst)
                copied.append(rel.replace(os.sep, "/"))
    return copied


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


AIRGAP_GUIDE = """# 에어갭 설치 가이드 (bts-sbom 설치 번들)

이 번들은 의존성 0(stdlib-only) 도구의 **소스 트리 그대로**다. 빌드도 pip도 네트워크도 없이
Python 3.9+만 있으면 실행된다.

## 1. 오프라인 실행

```bash
# 번들 폴더를 분석 대상 밖(예: /opt/bts-sbom)에 둔다
export PYTHONPATH=/opt/bts-sbom
python -m bts_sbom selfsbom            # 도구 자체 SBOM (의존성 0 증명)
python -m bts_sbom_app.cli scan <대상 폴더> --json
python -m bts_sbom_app.cli sbom <대상 폴더> --format cdx
```

분석 폴더 **안에서** 실행하지 않는다(캐시·결과물이 대상 트리에 생기지 않도록 도구가
자체 차단한다 — AC-1415/1424 계열).

## 2. OSV 로컬 캐시 시딩 (선택 — 오프라인 취약점 조회)

기본 캐시 위치는 실행 폴더의 `bts_sbom_osv_local.db`(SQLite). 환경변수
`BTS_SBOM_OSV_DB_PATH`로 임의 경로를 지정할 수 있다.

- **복제법**: 온라인망에서 `python -m bts_sbom_app.cli osv-seed`(또는 기존에 운영 중인
  캐시 DB)로 만든 DB 파일을 에어갭망으로 옮겨 `BTS_SBOM_OSV_DB_PATH`로 연결한다.
- 검증: `python -c "from bts_sbom_app.install_bundle import verify_seed; print(verify_seed('경로/bts_sbom_osv_local.db'))"`
  — 파일이 열리고 4개 테이블(exact_cache·vulns·pkg_map·import_meta)의 행 수를 보고한다.
- 캐시가 없어도 도구는 동작한다(취약점 조회는 unknown으로 정직 보고, 실패를 0 취약점으로
  보고하지 않는다 — AC-1423/1429 계열).

## 3. 무결성

`SHA256SUMS`가 번들 내 모든 파일의 다이제스트를 담는다. 수신 측 검증:

```bash
sha256sum -c SHA256SUMS    # (Git Bash / Linux) 또는
python -c "from bts_sbom_app.install_bundle import verify_ledger; print(verify_ledger('번들폴더'))"
```
"""


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_ledger(bundle_dir: str) -> Dict[str, Any]:
    """Recompute every digest in the bundle's SHA256SUMS; a missing or changed file is a failure."""
    ledger = os.path.join(bundle_dir, "SHA256SUMS")
    if not os.path.isfile(ledger):
        return {"ok": False, "reason": "SHA256SUMS missing", "checked": 0, "failed": []}
    failed: List[str] = []
    checked = 0
    with open(ledger, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line:
                continue
            digest, rel = line.split("  ", 1)
            p = os.path.join(bundle_dir, rel)
            checked += 1
            if not os.path.isfile(p) or _sha256(p) != digest:
                failed.append(rel)
    return {"ok": not failed, "checked": checked, "failed": failed[:20]}


def verify_seed(db_path: str) -> Dict[str, Any]:
    """Check a copied OSV cache DB opens and report the row counts of its 4 tables (measured)."""
    import sqlite3
    out: Dict[str, Any] = {"db": db_path, "exists": os.path.isfile(db_path)}
    if not out["exists"]:
        return out
    conn = sqlite3.connect(db_path)
    try:
        counts = {}
        for t in ("exact_cache", "vulns", "pkg_map", "import_meta"):
            try:
                counts[t] = conn.execute("SELECT COUNT(*) FROM %s" % t).fetchone()[0]
            except sqlite3.Error:
                counts[t] = None
        out["tables"] = counts
        out["ok"] = all(v is not None for v in counts.values())
    finally:
        conn.close()
    return out


def make_bundle(out_dir: str, *, source_root: Optional[str] = None) -> Dict[str, Any]:
    """Assemble the portable install bundle into ``out_dir``. Returns the manifest."""
    root = source_root or _repo_root()
    if os.path.abspath(out_dir) == os.path.abspath(root) or os.path.abspath(out_dir).startswith(os.path.abspath(root) + os.sep):
        raise ValueError("--out must be outside the tool's own source tree")
    manifest: Dict[str, Any] = {"out": out_dir, "source_root": root, "artifacts": []}
    os.makedirs(out_dir, exist_ok=True)
    copied = _copy_source(root, out_dir)
    manifest["files"] = len(copied)
    manifest["packages"] = sorted({p.split("/")[0] for p in copied})

    # the tool's own SBOM - the dependency-0 proof travels with the bundle
    from bts_sbom.cli import build_self_sbom
    doc = build_self_sbom()
    p = os.path.join(out_dir, "self_sbom.json")
    _write(p, json.dumps(doc, ensure_ascii=False, indent=1))
    n_self = len(doc.get("components") or []) + (1 if (doc.get("metadata") or {}).get("component") else 0)
    manifest["self_sbom"] = {"path": "self_sbom.json", "components": n_self}
    manifest["artifacts"].append(p)

    p = os.path.join(out_dir, "INSTALL_AIRGAP.md")
    _write(p, AIRGAP_GUIDE)
    manifest["artifacts"].append(p)

    # the ledger over everything bundled so far (its own file is added after hashing the rest)
    ledger_rel: List[str] = []
    for dp, _, fns in os.walk(out_dir):
        for fn in sorted(fns):
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, out_dir).replace(os.sep, "/")
            ledger_rel.append((rel, _sha256(full)))
    p = os.path.join(out_dir, "SHA256SUMS")
    _write(p, "".join("%s  %s\n" % (d, rel) for rel, d in sorted(ledger_rel)))
    manifest["ledger"] = {"path": "SHA256SUMS", "entries": len(ledger_rel)}
    manifest["artifacts"].append(p)
    manifest["generated_at"] = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    return manifest
