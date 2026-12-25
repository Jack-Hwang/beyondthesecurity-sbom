"""Remediation planning: the lowest version of each package that clears ALL its advisories, verified against OSV.

plan()   one plan per (ecosystem, package, installed version): safe = max of the per-advisory fixed versions
         (each taken from the range that actually contains the installed version).
verify() re-queries OSV for the candidate (package, safe) itself; if it is still affected the plan bumps to the
         next fix and repeats (<= max_rounds). Outcomes are recorded, never assumed:
           verification.clean = True   OSV answered and knows no advisory for the candidate
           verification.clean = False  advisories remain (residual ids listed; an unfixable one stops the loop)
           verification.clean = None   OSV could not be reached - NOT treated as clean
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List

from . import engine, maven_registry, osv, versions

_SEV = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0, "NONE": 0}


def plan(components: List[Dict[str, Any]], vulns: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    comp_by = {(c["ecosystem"].lower(), engine._canon(c["ecosystem"], c["name"]), c["version"]): c for c in components}
    groups: Dict[tuple, List[Dict[str, Any]]] = {}
    for v in vulns:
        groups.setdefault((v["ecosystem"].lower(), engine._canon(v["ecosystem"], v["package"]), v["version"]), []).append(v)
    plans: List[Dict[str, Any]] = []
    for key, vs in groups.items():
        c = comp_by.get(key) or {}
        fixes = [v["fixed_version"] for v in vs if v.get("fixed_version")]
        order = versions.scheme_of(vs[0]["ecosystem"])
        safe = versions.max_version(fixes, order)
        cur = vs[0]["version"]
        clears = sorted({v["id"] for v in vs if v.get("fixed_version")})
        unc = sorted({v["id"] for v in vs if not v.get("fixed_version")})
        mj = bool(safe) and versions.major(safe, order) != versions.major(cur, order)
        plans.append({
            "component": vs[0]["package"], "ecosystem": vs[0]["ecosystem"], "current_version": cur,
            "safe_version": safe, "status": "upgrade" if safe else "no_fix", "clears": clears, "uncleared": unc,
            "cve_count": len(vs), "major_bump": mj, "breaking_risk": "high" if mj else "low",
            "relationship": c.get("relationship") or "", "files": c.get("files") or sorted({f for v in vs for f in v["files"]}),
            "max_severity": max((v["severity"] for v in vs), key=lambda s: _SEV.get(s, 0)),
            "max_cvss": max([v["cvss"] for v in vs if v.get("cvss") is not None] or [None]) if any(
                v.get("cvss") is not None for v in vs) else None,
            "verification": {"clean": None, "method": "not_run", "rounds": 0, "residual": []}})
        if c.get("query_name"):
            plans[-1]["advisory_name"] = c["query_name"]      # the source package advisories are filed under
    plans.sort(key=lambda p: (-_SEV.get(p["max_severity"], 0), -p["cve_count"], p["component"].lower()))
    return plans


def _is_maven(p: Dict[str, Any]) -> bool:
    return str(p.get("ecosystem") or "").lower() == "maven" and ":" in str(p.get("component") or "")


def _asked_as(p: Dict[str, Any]) -> str:
    """The name OSV is asked about: a distro plan lists the binary package but advisories name its source (BSA-AC-1403)."""
    return str(p.get("advisory_name") or p["component"])


def _set_candidate(p: Dict[str, Any], version: str) -> None:
    order = versions.scheme_of(p.get("ecosystem", ""))
    p["safe_version"] = version
    p["major_bump"] = versions.major(version, order) != versions.major(p["current_version"], order)
    p["breaking_risk"] = "high" if p["major_bump"] else "low"


def _check_published(plans: List[Dict[str, Any]]) -> None:
    """AC-1324: is each Maven candidate PUBLISHED?  Records verification.exists (True / False / None) and, for an unpublished
    candidate, replaces it by the smallest published release above it - or, when none exists, turns the plan into no_fix."""
    if not plans:
        return
    regs = maven_registry.listings([p["component"] for p in plans])
    for p in plans:
        v, lst, cand = p["verification"], regs[p["component"]], p["safe_version"]
        has = lst.has(cand)
        v["exists"] = has
        if has is None:                                         # not read (unreachable / not on Central): unverified, not "missing"
            v["exists_reason"] = lst.reason
            continue
        if has:
            v.pop("exists_reason", None)
            continue
        # the index does not list it: ask a second time, against the version's OWN pom (an index can lag a real release)
        confirmed = maven_registry.pom_exists(p["component"], cand)
        if confirmed:
            v["exists"] = True
            v["exists_reason"] = "%s is not (yet) listed in Maven Central's index (index lags); its own POM exists on Central" % cand
            continue
        if confirmed is None:
            v["exists"] = None
            v["exists_reason"] = "%s is absent from Maven Central's index and could not be checked against its own POM" % cand
            continue
        repl = maven_registry.next_published(lst, cand)
        listed = "Maven Central lists %d version(s), the last is %s" % (len(lst.versions), lst.last() or "-")
        if repl:
            v["adjusted_from"] = v.get("adjusted_from") or cand
            v["exists"] = True
            v["exists_reason"] = "%s is not published (%s); the next published release is %s" % (cand, listed, repl)
            _set_candidate(p, repl)
            continue
        v.update(clean=False, stopped="not_published", exists_reason="%s is not published and no later release exists (%s)" % (cand, listed))
        p.update(status="no_fix", unpublished_candidate=cand, safe_version="", major_bump=False, breaking_risk="low",
                 uncleared=sorted(set(p.get("uncleared") or []) | set(p.get("clears") or [])), clears=[])


def _align_families(plans: List[Dict[str, Any]]) -> None:
    """AC-1325: Maven plans with the same groupId AND the same current version are one release family - they end on ONE target
    (the highest member candidate), only when it is published for every member and OSV knows no advisory for it."""
    groups: Dict[tuple, List[Dict[str, Any]]] = {}
    for p in plans:
        v = p.get("verification") or {}
        if _is_maven(p) and p.get("status") == "upgrade" and p.get("safe_version") and v.get("exists") is not False and v.get("clean") is True:
            groups.setdefault((p["component"].split(":", 1)[0], p["current_version"]), []).append(p)
    for (group, cur), members in groups.items():
        if len(members) < 2:
            continue
        target = versions.max_version(m["safe_version"] for m in members) or ""
        fam: Dict[str, Any] = {"group": group, "from": cur, "members": sorted(m["component"] for m in members), "target": target, "aligned": True}
        changing = [m for m in members if m["safe_version"] != target]
        if changing:
            regs = maven_registry.listings([m["component"] for m in members])
            gone = [m["component"] for m in members if regs[m["component"]].has(target) is not True]
            if gone:
                fam.update(aligned=False, reason="%s is not (verifiably) published for %s - not forced on the family" % (target, ", ".join(sorted(gone))))
            else:
                coords = [(m["ecosystem"], m["component"], target) for m in changing]
                res = osv.query_batch(coords)
                bad = [c[1] for c in coords if res.get(c) != []]
                if bad:
                    fam.update(aligned=False, reason="%s is not verified clean for %s - not forced on the family" % (target, ", ".join(sorted(bad))))
                else:
                    for m in changing:
                        m["verification"]["aligned_from"] = m["safe_version"]
                        _set_candidate(m, target)
        for m in members:
            m["verification"]["family"] = dict(fam)


def _record_relocations(plans: List[Dict[str, Any]]) -> None:
    """AC-1326: a relocation declared by the last published POM of a planned Maven coordinate is recorded on the plan."""
    maven = [p for p in plans if _is_maven(p)]
    names = sorted({p["component"] for p in maven})
    if not names:
        return
    regs = maven_registry.listings(names)
    with ThreadPoolExecutor(max_workers=max(1, min(8, len(names)))) as pool:
        rels = dict(zip(names, pool.map(lambda n: maven_registry.relocation(n, regs[n]), names)))
    for p in maven:
        if rels.get(p["component"]):
            p["relocation"] = dict(rels[p["component"]])


def verify(plans: List[Dict[str, Any]], max_rounds: int = 3) -> List[Dict[str, Any]]:
    active = [p for p in plans if p.get("safe_version")]
    for p in active:
        p["verification"] = {"clean": None, "method": "osv_recheck", "rounds": 0, "residual": [], "bumped_from": None}
        if _is_maven(p):
            p["verification"]["exists"] = None
    for rnd in range(1, max_rounds + 1):
        pend = [p for p in active if p["verification"]["clean"] is None and not p["verification"].get("stopped")]
        _check_published([p for p in pend if _is_maven(p)])           # may adjust a candidate or turn the plan into no_fix
        pend = [p for p in pend if not p["verification"].get("stopped")]
        if not pend:
            break
        res = osv.query_batch([(p["ecosystem"], _asked_as(p), p["safe_version"]) for p in pend])
        need: Dict[int, Dict[str, Any]] = {}            # keyed by plan identity: two plans (e.g. lodash 4.13.1 and 4.17.11)
        for p in pend:                                  # can share the same package and candidate version
            ids = res.get((p["ecosystem"], _asked_as(p), p["safe_version"]))
            p["verification"]["rounds"] = rnd
            if ids is None:                              # query failed -> stay unverified, stop retrying this plan
                p["verification"]["stopped"] = "osv_unreachable"
            elif not ids:
                p["verification"]["clean"] = True
            else:
                need[id(p)] = {"plan": p, "ids": ids}
        if not need:
            continue
        docs = osv.get_vulns([i for n in need.values() for i in n["ids"]])
        for n in need.values():
            p = n["plan"]
            bump: List[str] = []
            residual: List[str] = []
            for vid in n["ids"]:
                doc = docs.get(vid)
                if not doc:
                    residual.append(vid)
                    continue
                fx, hit = engine.fixed_versions(doc, _asked_as(p), p["ecosystem"], p["safe_version"])
                if not hit:
                    continue                               # advisory id listed but this version is outside its ranges
                (bump.extend(fx) if fx else residual.append(vid))
            order = versions.scheme_of(p["ecosystem"])
            nv = versions.max_version(bump, order)
            if residual:
                p["verification"].update(clean=False, residual=sorted(set(residual)))
            if nv and versions.compare(nv, p["safe_version"], order) > 0:
                p["verification"]["bumped_from"] = p["verification"].get("bumped_from") or p["safe_version"]
                _set_candidate(p, nv)
                if not residual:
                    p["verification"]["clean"] = None       # re-check the new candidate next round
            elif not residual:
                p["verification"]["clean"] = True           # ids listed but none applies to this version
    for p in active:
        if p["verification"]["clean"] is None and p["verification"].get("rounds", 0) >= max_rounds \
                and not p["verification"].get("stopped"):
            p["verification"]["stopped"] = "max_rounds"
    _align_families(plans)
    _record_relocations(plans)
    return plans


def summary(plans: List[Dict[str, Any]]) -> Dict[str, Any]:
    up = [p for p in plans if p["status"] == "upgrade"]
    return {"plans": len(plans), "upgrade": len(up), "no_fix": len(plans) - len(up),
            "verified_clean": sum(1 for p in up if p["verification"]["clean"] is True),
            "verified_dirty": sum(1 for p in up if p["verification"]["clean"] is False),
            "unverified": sum(1 for p in up if p["verification"]["clean"] is None),
            "major_bumps": sum(1 for p in up if p["major_bump"]),
            "unpublished": sum(1 for p in plans if (p.get("verification") or {}).get("exists") is False),
            "registry_unchecked": sum(1 for p in up if _is_maven(p) and (p.get("verification") or {}).get("exists") is None)}
