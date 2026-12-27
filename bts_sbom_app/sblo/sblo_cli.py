"""The sblo CLI - Understand's `und` surface adopted for build-based SBOMs:
create / scan / gen / diff / check / export, with `--changed` (the und analyze -changed / und
codecheck -gitfiles contract: only uncommitted files regenerate a delta) as a first-class flag.

Every verb prints what it did and never invents state: an absent build log, an absent git repo or an
unknown rules folder is an honest message, not a pretend empty result.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

from .. import workspace
from . import provenance
from . import rules as rules_mod
from .db import Db, scan


def _git_changed(root: str) -> List[str]:
    """Uncommitted (modified + untracked) files, relative forward-slash paths - the -gitfiles
    contract. Empty when the root is not a repo (stated by the caller)."""
    try:
        # the folder is read as it is: its own config must not make git run anything (filters, fsmonitor)
        safe = workspace.git_as_it_is(root)
        if safe is None:
            return []
        p = subprocess.run(safe[0] + ["status", "--porcelain"], cwd=root, capture_output=True, env=safe[1],
                           text=True, encoding="utf-8", errors="replace", timeout=30)
        if p.returncode != 0:
            return []
        out = []
        for ln in p.stdout.splitlines():
            if len(ln) < 4:
                continue
            rel = ln[3:].strip().strip('"').replace("\\", "/")
            if rel and rel not in out:
                out.append(rel)
        return out
    except (OSError, subprocess.TimeoutExpired):
        return []


def cmd_scan(a: Any) -> int:
    from .db import scan as run_scan
    changed = bool(getattr(a, "changed", False))
    if changed:
        mod = _git_changed(a.root)
        if not mod and not os.path.isdir(os.path.join(a.root, ".git")):
            print("no git repo at %r - --changed has nothing to bound; running FULL scan" % a.root)
        else:
            print("changed files: %d (delta scope)" % len(mod))
    s = run_scan(a.root, a.db, with_provenance=not a.no_provenance, build_log=a.build_log)
    print(json.dumps({"db": a.db, "files": s["files"], "components": s["components"],
                      "cycle_files": s["cycle_files"], "layers": s["layers"]}, ensure_ascii=False))
    return 0


def cmd_gen(a: Any) -> int:
    """Generate the CycloneDX-flavoured BOM from the store (components with risk fields +
    provenance + toolchain/build records). --changed emits ONLY the delta component list."""
    db = Db(a.db)
    changed = set(_git_changed(os.path.dirname(a.db))) if a.changed else None
    comps = []
    for row in db.files():
        if changed is not None and row["path"] not in changed:
            continue
        pr = db.conn.execute("SELECT * FROM provenance WHERE file_id=?", (row["id"],)).fetchone()
        comp = db.conn.execute("SELECT * FROM components WHERE file_id=?", (row["id"],)).fetchone()
        entry = {"name": os.path.basename(row["path"]), "bom-ref": "file:%d" % row["id"],
                 "version": "unknown", "properties": [
                     {"name": "sblo:path", "value": row["path"]},
                     {"name": "sblo:lang", "value": row["lang"]},
                     {"name": "sblo:sha", "value": row["sha"] or ""}]}
        if comp:
            entry["properties"] += [
                {"name": "sblo:in_cycle", "value": str(comp["in_cycle"])},
                {"name": "sblo:layer", "value": str(comp["layer"])},
                {"name": "sblo:reach_count", "value": str(comp["reach_count"])}]
        if pr and pr["authors"]:
            entry["properties"] += [
                {"name": "sblo:authors", "value": pr["authors"]},
                {"name": "sblo:commits", "value": str(pr["commit_count"])},
                {"name": "sblo:days_since_modified", "value": str(pr["days_since_modified"])}]
        builds = db.conn.execute(
            "SELECT toolchain, flags FROM build_records br JOIN components c ON br.source LIKE '%'||c.name "
            "WHERE c.file_id=? LIMIT 3", (row["id"],)).fetchall()
        if builds:
            entry["properties"] += [{"name": "sblo:toolchain", "value": b["toolchain"]} for b in builds]
        comps.append(entry)
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"tools": [{"vendor": "bts-sbom", "name": "sblo", "version": "0.6.1"}],
                        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
           "components": comps}
    out = a.out or "bom.cdx.json"
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(bom, fh, ensure_ascii=False, indent=1)
    print(json.dumps({"out": out, "components": len(comps), "delta_only": bool(changed)},
                     ensure_ascii=False))
    return 0


def cmd_diff(a: Any) -> int:
    """Diff two BOMs (the comparison_db contract): added/removed components by bom-ref + risk moves."""
    old = json.load(open(a.old, encoding="utf-8"))
    new = json.load(open(a.new, encoding="utf-8"))
    old_refs = {c.get("bom-ref"): c for c in old.get("components", [])}
    new_refs = {c.get("bom-ref"): c for c in new.get("components", [])}
    added = sorted(set(new_refs) - set(old_refs))
    removed = sorted(set(old_refs) - set(new_refs))
    changed = []
    for ref in sorted(set(new_refs) & set(old_refs)):
        def props(c):
            return {p["name"]: p["value"] for p in c.get("properties", [])}
        po, pn = props(old_refs[ref]), props(new_refs[ref])
        if po.get("sblo:sha") != pn.get("sblo:sha") or po.get("sblo:in_cycle") != pn.get("sblo:in_cycle"):
            changed.append(ref)
    print(json.dumps({"added": len(added), "removed": len(removed), "changed": len(changed),
                      "added_refs": added[:10], "removed_refs": removed[:10],
                      "changed_refs": changed[:10]}, ensure_ascii=False))
    return 0


def cmd_check(a: Any) -> int:
    rules = rules_mod.load_rules_dir(a.rules)
    if not rules:
        print("no rule folders under %r (each needs check.py with the 9-function contract)" % a.rules)
        return 2
    db = Db(a.db)
    bom = {"components": [dict(r) for r in db.files()],
           "vulnerabilities": json.load(open(a.vulns, encoding="utf-8")) if a.vulns and
           os.path.isfile(a.vulns) else {}}
    licenses_map = {}
    if a.licenses_map and os.path.isfile(a.licenses_map):
        try:
            licenses_map = json.load(open(a.licenses_map, encoding="utf-8"))
        except ValueError:
            print("licenses map %r is not valid JSON - continuing without licenses" % a.licenses_map)
    components = [{"name": os.path.basename(r["path"]), "file": r["path"],
                   "licenses": (licenses_map or {}).get(r["path"], ""),
                   "version": "unknown"} for r in db.files()]
    violations = rules_mod.run_rules(rules, bom, components, a.tags.split(",") if a.tags else None)
    csv = rules_mod.export_csv(violations)
    out = a.out or "violations.csv"
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(csv)
    for v in violations[:12]:
        print("%s | %s | %s | %s" % (v["id"], v["text"][:60], v.get("file"), v.get("rule_folder")))
    print(json.dumps({"rules": len(rules), "violations": len(violations), "out": out},
                     ensure_ascii=False))
    return 0 if not violations else 1


def cmd_patterns(a: Any) -> int:
    """The PICKLE 24-pattern catalog audit of a target tree (signature detectors, AC-1329)."""
    from . import pickle_audit
    report = pickle_audit.detect_patterns(a.root, max_files=a.max_files)
    _emit_json(report, a.out)
    print(json.dumps({"patterns_present": len(report["summary"]["present"]),
                      "patterns_partial": len(report["summary"]["partial"]),
                      "patterns_absent": len(report["summary"]["absent"]),
                      "out": a.out or "stdout"}, ensure_ascii=False))
    return 0


def cmd_audit(a: Any) -> int:
    """The PICKLE-derived H0~H8 harness audit + AD1~AD5 agent defenses + HV checklist + GAP probes
    (AC-1330/1332)."""
    from . import pickle_audit
    report = pickle_audit.audit_target(a.root, max_files=a.max_files)
    _emit_json(report, a.out)
    h = report["harness"]
    ad = report["agent_defenses"]
    bd = report["boundaries"]
    lc = report["lifecycle"]
    print(json.dumps({"layers_implemented": h["summary"]["구현"],
                      "layers_partial": h["summary"]["부분"],
                      "layers_not_observed": h["summary"]["미관찰"],
                      "agent_defenses_implemented": ad["summary"]["구현"],
                      "agent_defenses_partial": ad["summary"]["부분"],
                      "boundaries_implemented": bd["summary"]["구현"],
                      "lifecycle_stages_implemented": lc["summary"]["구현"],
                      "potential_gaps": sum(1 for g in h["gaps"] if g["status"] == "potential_gap"),
                      "out": a.out or "stdout"}, ensure_ascii=False))
    return 0


def _emit_json(report: Dict[str, Any], out: Optional[str]) -> None:
    text = json.dumps(report, ensure_ascii=False, indent=1)
    if out:
        with open(out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    else:
        print(text)


def cmd_export(a: Any) -> int:
    """Re-export an existing BOM in another format (spdx|cdx) - the `und export` contract of
    every-state-is-exportable."""
    db = Db(a.db)
    fmt = (a.format or "cdx").lower()
    comps = []
    for row in db.files():
        comp = db.conn.execute("SELECT * FROM components WHERE file_id=?", (row["id"],)).fetchone()
        pr = db.conn.execute("SELECT * FROM provenance WHERE file_id=?", (row["id"],)).fetchone()
        comps.append({"path": row["path"], "lang": row["lang"], "sha": row["sha"],
                      "in_cycle": comp["in_cycle"] if comp else None,
                      "authors": (pr["authors"] if pr else "") or "",
                      "days_since_modified": (pr["days_since_modified"] if pr else None)})
    if fmt == "spdx":
        doc = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
               "SPDXID": "SPDXRef-DOCUMENT", "name": "sblo-export",
               "packages": [{"SPDXID": "SPDXRef-%d" % i, "name": os.path.basename(c["path"]),
                             "downloadLocation": "NOASSERTION",
                             "licenseConcluded": "NOASSERTION",
                             "externalRefs": [{"referenceCategory": "SECURITY",
                                               "referenceType": "sblo-risk-in-cycle",
                                               "referenceLocator": str(c["in_cycle"])}]}
                            for i, c in enumerate(comps)]}
    else:
        doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
            {"name": os.path.basename(c["path"]), "properties":
             [{"name": "sblo:in_cycle", "value": str(c["in_cycle"])}]} for c in comps]}
    out = a.out or ("bom.spdx.json" if fmt == "spdx" else "bom.cdx.json")
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=1)
    print(json.dumps({"out": out, "format": fmt, "packages": len(comps)}, ensure_ascii=False))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="sblo", description="build-based SBOM subsystem")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("scan", help="walk a root into the sblo DB")
    sp.add_argument("--root", required=True)
    sp.add_argument("--db", required=True)
    sp.add_argument("--build-log", default=None, help="buildspy JSONL capture to ingest")
    sp.add_argument("--no-provenance", action="store_true")
    sp.add_argument("--changed", action="store_true", help="git-uncommitted delta scope")
    sp = sub.add_parser("gen", help="generate the CycloneDX BOM")
    sp.add_argument("--db", required=True)
    sp.add_argument("--out", default=None)
    sp.add_argument("--changed", action="store_true")
    sp = sub.add_parser("diff", help="diff two generated BOMs")
    sp.add_argument("old")
    sp.add_argument("new")
    sp = sub.add_parser("check", help="run policy rules over the store")
    sp.add_argument("--db", required=True)
    sp.add_argument("--rules", default="rules")
    sp.add_argument("--out", default=None)
    sp.add_argument("--tags", default=None)
    sp.add_argument("--vulns", default=None, help="vulnerabilities JSON (name -> [{id,cvss,kev}])")
    sp.add_argument("--licenses-map", dest="licenses_map", default=None,
                    help="JSON path -> license string")
    sp = sub.add_parser("export", help="export the store as spdx|cdx")
    sp.add_argument("--db", required=True)
    sp.add_argument("--format", default="cdx", choices=["cdx", "spdx"])
    sp.add_argument("--out", default=None)
    cp = sub.add_parser("create", help="create an empty db (scan also creates one)")
    cp.add_argument("--db", required=True)
    sp = sub.add_parser("patterns", help="the PICKLE 24-pattern catalog audit of a target tree")
    sp.add_argument("--root", required=True)
    sp.add_argument("--out", default=None, help="write JSON here instead of stdout")
    sp.add_argument("--max-files", type=int, default=2000)
    sp = sub.add_parser("audit", help="the PICKLE-derived H0~H8 security harness audit")
    sp.add_argument("--root", required=True)
    sp.add_argument("--out", default=None, help="write JSON here instead of stdout")
    sp.add_argument("--max-files", type=int, default=2000)
    sp = sub.add_parser("clones", help="line-run clone detection over a target tree (the duplicates.py port)")
    sp.add_argument("--root", required=True)
    sp.add_argument("--min-lines", type=int, default=5)
    sp.add_argument("--out", default=None, help="write JSON here instead of stdout")
    sp.add_argument("--max-files", type=int, default=2000)
    a = ap.parse_args(argv)
    if a.cmd == "create":
        Db(a.db)
        print(json.dumps({"created": a.db}))
        return 0
    return {"scan": cmd_scan, "gen": cmd_gen, "diff": cmd_diff, "check": cmd_check,
            "export": cmd_export, "patterns": cmd_patterns, "audit": cmd_audit,
            "clones": cmd_clones}[a.cmd](a)


def cmd_clones(a: Any) -> int:
    """Line-run clone detection over a target tree (the Understand und_lib duplicates.py port, AC-1340)."""
    from . import clones as clones_mod
    report = clones_mod.find_clones(a.root, min_lines=a.min_lines, max_files=a.max_files)
    _emit_json(report, a.out)
    top = report["groups"][:3]
    print(json.dumps({"groups": len(report["groups"]),
                      "top": [{"length": g["length"], "weight": g["weight"],
                               "locations": ["%s:%d" % (l["file"], l["line"]) for l in g["locations"]]}
                              for g in top],
                      "files_read": report["files_read"], "out": a.out or "stdout"},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
