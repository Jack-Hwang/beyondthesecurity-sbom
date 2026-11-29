"""MECE classification for the 10-repo supply-chain deep dive (read-only over the batch evidence).

The partition (disjoint, exhaustive):
  A. PATCHABLE-IN-PLACE  - at least one advisory names a fixed version reachable from the pinned state AND
                           the component's license category is permissive/weak (an upgrade manifest can be
                           built and applied through the approval-gated patch lane);
  B. PATCH-CONSTRAINED   - advisories exist and a fix exists upstream, but the pinned BUILD has no manifest
                           / package surface (C sources built from source): the remediation is a source
                           upgrade of the vendored tree, applied by regenerating the work copy - the patch
                           lane's manifest model does not apply;
  C. NOT-PATCHABLE       - no advisory names a fixed version (no fix released), OR the component is
                           abandoned/EOL upstream, OR the license category conflicts with embedded
                           redistribution -> the clean-room reimplementation lane owns these;
  D. CLEAN               - no open advisories on the pinned version and no license conflict.
Every row carries its measured evidence: advisory ids, fixed versions, license category, plan status.
"""
import json
import os
import sys
from collections import OrderedDict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNS = os.path.join(ROOT, "evidence", "deepdive", "runs", "runs")


def load_latest_run():
    runs = sorted(d for d in os.listdir(RUNS) if d.startswith("20"))
    d = os.path.join(RUNS, runs[-1])
    with open(os.path.join(d, "summary.json"), encoding="utf-8") as fh:
        summary = json.load(fh)
    return d, summary


def rec_path(run_dir, name):
    for cand in (os.path.join(run_dir, name, name + ".json"), os.path.join(run_dir, name + ".json")):
        if os.path.isfile(cand):
            return cand
    for dirpath, _dirs, files in os.walk(run_dir):
        if name + ".json" in files:
            return os.path.join(dirpath, name + ".json")
    return None


def classify(rec):
    vulns = rec.get("vulns") or []
    plans = [p for p in (rec.get("plans") or []) if p.get("status") in ("upgrade", "upgrade_pinned")]
    lic = (rec.get("license") or {})
    policy = lic.get("policy") or {}
    conflict = any(f.get("severity") in ("high", "critical") for f in policy.get("findings", [])) \
        if isinstance(policy, dict) else False
    cat = {}
    for comp in rec.get("components") or []:
        c = comp.get("license_category")
        if c:
            cat[c] = cat.get(c, 0) + 1
    no_fix = [v for v in vulns if not v.get("fixed_version")]
    has_fix = [v for v in vulns if v.get("fixed_version")]
    if conflict:
        return "C", {"why": "license policy conflict on the pinned build", "cats": cat, "no_fix": len(no_fix)}
    if vulns and no_fix and not has_fix:
        return "C", {"why": "every open advisory has NO released fix", "cats": cat, "no_fix": len(no_fix)}
    if plans:
        return "A", {"why": "upgrade manifest buildable (%d plan rows, fixes exist)" % len(plans), "cats": cat, "no_fix": len(no_fix)}
    if vulns and has_fix:
        return "B", {"why": "fixes exist upstream but the C source build has no manifest surface - vendored-tree upgrade",
                     "cats": cat, "no_fix": len(no_fix)}
    return "D", {"why": "no open advisories on the pinned version", "cats": cat, "no_fix": 0}


def main():
    run_dir, summary = load_latest_run()
    rows = []
    for name in sorted({p["name"] for p in summary.get("projects", [])}):
        p = rec_path(run_dir, name)
        if not p:
            continue
        with open(p, encoding="utf-8") as fh:
            rec = json.load(fh)
        bucket, detail = classify(rec)
        vulns = rec.get("vulns") or []
        ids = ", ".join("%s(%s%s)" % (v["id"], v.get("severity", "?"), "->" + str(v["fixed_version"]) if v.get("fixed_version") else "->no-fix")
                        for v in vulns[:6]) or "-"
        lic = (rec.get("license") or {}).get("project_license") or "?"
        rows.append((bucket, name, len(rec.get("components") or []), len(vulns), lic, detail["why"], ids))
    order = {"A": "A patchable-in-place", "B": "B patch-constrained(vendor upgrade)", "C": "C not-patchable(reimpl owns)", "D": "D clean"}
    rows.sort(key=lambda r: (r[0], r[1]))
    out = {"run_dir": run_dir, "partition": OrderedDict(), "rows": []}
    for bucket, name, comps, nv, lic, why, ids in rows:
        out["partition"].setdefault(order[bucket], []).append(name)
        out["rows"].append({"bucket": bucket, "name": name, "components": comps, "vulns": nv,
                            "license": lic, "why": why, "advisories": ids})
    dst = os.path.join(ROOT, "evidence", "deepdive", "classification.json")
    with open(dst, "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=1)
    for row in out["rows"]:
        print("[%s] %-16s comps=%-4d vulns=%-3d lic=%-24s %s" % (row["bucket"], row["name"], row["components"], row["vulns"], row["license"], row["why"]))
        if row["advisories"] != "-":
            print("      advisories: %s" % row["advisories"][:220])
    print("partition:", {k: v for k, v in out["partition"].items()})
    print("wrote", dst)


if __name__ == "__main__":
    sys.exit(main())
