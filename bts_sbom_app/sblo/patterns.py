"""Design-pattern recognizers over the sblo graph store - the clean-room integration of the
object-oriented design & patterns course (13 lectures: paradigm, UML, principles, the GoF
families, refactoring). Each recognizer measures concrete AST-level signals the scanner
records (base edges, NotImplementedError raises, ``return self``, ``cls(...)`` calls, attr
assignments, call edges) and labels a class a CANDIDATE with the exact signal list as its
evidence - a pattern is claimed only when every signal its label requires is present, and a
class matching nothing produces no claim. Signals come from the record, never from a name
guess: the detectors are deterministic, so the same tree always yields the same candidates.
AC: BSA-AC-1443.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .db import Db

_COURSE = {
    "singleton": "L8-1 책임패턴(1)",
    "observer": "L8-1 책임패턴(1)",
    "factory_method": "L10 생성패턴",
    "builder": "L10 생성패턴",
    "template_method": "L11-2 오퍼레이션패턴",
    "strategy": "L11-2 오퍼레이션패턴",
    "state": "L11-2 오퍼레이션패턴",
    "command": "L12 커멘드·데코레이터·반복자",
    "decorator": "L12 커멘드·데코레이터·반복자",
    "proxy": "L8-2 책임패턴(2)",
    "adapter": "L6 인터페이스패턴",
    "facade": "L6 인터페이스패턴",
    "composite": "L7 컴포지트·브리지",
    "iterator": "L12 커멘드·데코레이터·반복자",
    "prototype": "L11-1 생성패턴(2)",
    "chain_of_responsibility": "L8-2 책임패턴(2)",
    "flyweight": "L8-2 책임패턴(2)",
    "abstract_factory": "L10 생성패턴",
    "memento": "L11-1 생성패턴(2)",
    "mediator": "L8-1 책임패턴(1)",
    "bridge": "L7 컴포지트·브리지",
    "visitor": "GoF 23/23 완주(강의 외 보강)",
    "interpreter": "GoF 23/23 완주(강의 외 보강)",
}


class _Graph:
    """The class/method view of one scanned store: bases, methods (with their metrics and signals), calls."""

    def __init__(self, db: Db):
        self.classes: Dict[str, Dict[str, Any]] = {}
        methods_by_class: Dict[str, Dict[str, Dict[str, Any]]] = {}
        for e in db.ents():
            if e.get("kind") == "py class":
                self.classes[e["longname"]] = {"name": e["name"], "bases": [], "methods": {}}
            elif e.get("kind") == "py function":
                longname = e.get("longname") or ""
                m = {"name": e["name"], "longname": longname, "metrics": db.metrics(e["id"]),
                     "calls": set(), "attr_sets": set(), "attr_ctors": set(), "attr_params": set(),
                     "attr_colls": set(), "attr_restores": set()}
                methods_by_class.setdefault(longname.rsplit(".", 1)[0] if "." in longname else "", {})[e["name"]] = m
        # attach methods to their classes, then read the refs (base edges + call/attr_set/attr_ctor names)
        for cid, cls in self.classes.items():
            cls["methods"] = methods_by_class.get(cid, {})
        conn = db.conn
        eid_index: Dict[int, str] = {}
        for e in db.ents():
            eid_index[e["id"]] = e.get("longname") or e.get("name")
        for r in conn.execute("SELECT from_id, kind, to_id, to_name FROM refs"):
            frm = eid_index.get(r["from_id"])
            if not frm:
                continue
            # a name-resolved ref carries to_id (to_name nulled): recover the short name from the store,
            # an unresolved one keeps its recorded spelling - both are the name a detector matches on
            name = r["to_name"] or (eid_index.get(r["to_id"], "").rsplit(".", 1)[-1] if r["to_id"] else None)
            if not name:
                continue
            if r["kind"] == "base":
                if frm in self.classes:                      # a base edge's source IS the class itself (no dot)
                    self.classes[frm]["bases"].append(name)
                continue
            cls, _, meth = frm.rpartition(".")
            if r["kind"] in ("call", "attr_set", "attr_ctor", "attr_param", "attr_coll", "attr_restore") and meth and cls in self.classes:
                m = self.classes[cls]["methods"].get(meth)
                if m is not None:
                    key = {"call": "calls", "attr_set": "attr_sets", "attr_ctor": "attr_ctors",
                           "attr_param": "attr_params", "attr_coll": "attr_colls",
                           "attr_restore": "attr_restores"}[r["kind"]]
                    m.setdefault(key, set()).add(name)

    def held_ctors(self, cls: str) -> set:
        """The constructor names behind this class's stored attributes (the wrapper-family signal)."""
        out: set = set()
        for m in self.classes.get(cls, {}).get("methods", {}).values():
            out |= m.get("attr_ctors", set())
        return out

    def subclasses_of(self, base_name: str) -> List[str]:
        return sorted(c for c, v in self.classes.items() if base_name in v["bases"])

    def method(self, cls: str, name: str) -> Optional[Dict[str, Any]]:
        return self.classes.get(cls, {}).get("methods", {}).get(name)

    def callers_of(self, method_name: str, *, excluding: str = "") -> List[str]:
        """Classes whose methods call ``method_name`` (by recorded call name), excluding one class."""
        out: List[str] = []
        for cid, c in self.classes.items():
            if cid == excluding:
                continue
            for m in c["methods"].values():
                if method_name in m.get("calls", set()):
                    out.append(cid)
                    break
        return sorted(out)


def _signal(m: Optional[Dict[str, Any]], name: str) -> float:
    if not m:
        return 0.0
    return float((m.get("metrics") or {}).get(name) or 0)


def detect(db: Db) -> Dict[str, Any]:
    """Run every recognizer over the store; return candidates grouped by pattern with their measured signals."""
    g = _Graph(db)
    out: Dict[str, List[Dict[str, Any]]] = {p: [] for p in _COURSE}
    notes: List[str] = []

    # singleton (L8-1): __new__ caching on the class, or a classmethod factory returning a cached attr
    for cid, c in g.classes.items():
        new_m = g.method(cid, "__new__")
        get_m = next((g.method(cid, n) for n in ("instance", "get_instance", "current", "get") if g.method(cid, n)), None)
        cache = None
        if new_m is not None and new_m.get("attr_sets"):
            cache = "__new__ assigns %s" % ", ".join(sorted(new_m["attr_sets"]))
        elif get_m is not None and get_m.get("attr_sets"):
            cache = "%s() reads/writes %s" % (get_m["name"], ", ".join(sorted(get_m["attr_sets"])))
        if cache:
            out["singleton"].append({"class": cid, "signals": [cache], "course": _COURSE["singleton"]})

    # observer (L8-1): a notify() that calls update, with >=2 other classes implementing update
    for cid, c in g.classes.items():
        notify = g.method(cid, "notify")
        if notify is None or "update" not in notify.get("calls", set()):
            continue
        impls = sorted(k for k, v in g.classes.items() if "update" in v["methods"] and k != cid)
        if len(impls) >= 2:
            out["observer"].append({"class": cid, "signals": [
                "notify() calls update [O]", "%d classes implement update: %s" % (len(impls), ", ".join(impls[:4]))],
                "course": _COURSE["observer"]})

    # factory_method (L10): a create/build/from_*/make method that constructs via cls(...)
    for cid, c in g.classes.items():
        for mname, m in c["methods"].items():
            if _signal(m, "sig_cls_call") < 1:
                continue
            hinted = mname.startswith(("create", "build", "make", "from_")) or mname in ("new", "of")
            if hinted:
                out["factory_method"].append({"class": cid, "signals": [
                    "%s() calls cls(...) x%d [O] + 생성 힌트 이름" % (mname, int(_signal(m, "sig_cls_call")))],
                    "course": _COURSE["factory_method"]})
            else:
                notes.append("cls(...) call without a creation name hint: %s.%s (labelled candidate, not factory)" % (cid, mname))

    # builder (L10): >=2 chained setters returning self + a build() that constructs
    for cid, c in g.classes.items():
        chain = sorted(n for n, m in c["methods"].items() if _signal(m, "sig_returns_self") >= 1)
        build = g.method(cid, "build")
        ctor = bool(build) and any(x in g.classes or x == "cls" for x in build.get("calls", set()))
        if len(chain) >= 2 and build is not None and ctor:
            out["builder"].append({"class": cid, "signals": [
                "%d chained methods return self: %s" % (len(chain), ", ".join(chain[:5])),
                "build() constructs [O]"], "course": _COURSE["builder"]})

    # template_method (L11-2): a method calling >=2 sibling methods, one sibling raising NotImplementedError
    for cid, c in g.classes.items():
        for mname, m in c["methods"].items():
            callees = {x for x in m.get("calls", set()) if x in c["methods"] and x != mname}
            if len(callees) < 2:
                continue
            abstract = [x for x in callees if _signal(c["methods"].get(x), "sig_notimplemented")]
            if abstract:
                out["template_method"].append({"class": cid, "signals": [
                    "%s() calls %d sibling steps in order" % (mname, len(callees)),
                    "deferred step raises NotImplementedError: %s" % ", ".join(abstract[:3])],
                    "course": _COURSE["template_method"]})

    # strategy (L11-2): an abstract base + >=2 subclasses overriding the same method + an outside caller
    for cid, c in g.classes.items():
        abstract_m = next((n for n, m in c["methods"].items() if _signal(m, "sig_notimplemented")), None)
        if not abstract_m:
            continue
        subs = g.subclasses_of(c["name"])
        subs = [s for s in subs if abstract_m in g.classes[s]["methods"] and
                _signal(g.classes[s]["methods"][abstract_m], "sig_notimplemented") == 0]
        if len(subs) < 2:
            continue
        callers = g.callers_of(abstract_m, excluding=cid)
        if callers:
            out["strategy"].append({"class": cid, "signals": [
                "abstract %s() deferred" % abstract_m,
                "%d overriding strategies: %s" % (len(subs), ", ".join(subs[:4])),
                "called from: %s" % ", ".join(callers[:3])], "course": _COURSE["strategy"]})
            # state (L11-2): a caller that ALSO reassigns the holder attr (transition) turns the pair into State
            for caller in callers[:5]:
                cm = g.classes.get(caller, {}).get("methods", {})
                if any(m.get("attr_sets") for m in cm.values()):
                    out["state"].append({"class": caller, "signals": [
                        "calls %s() on a held object AND reassigns an attribute (transition) [O]" % abstract_m],
                        "course": _COURSE["state"]})
                    break

    # command (L12): a class defining both execute and undo
    for cid, c in g.classes.items():
        if "execute" in c["methods"] and "undo" in c["methods"]:
            out["command"].append({"class": cid, "signals": [
                "execute() + undo() pair [O]"], "course": _COURSE["command"]})

    # ---- wrapper family (round 4): receivers are measured two ways - a CONSTRUCTOR stored on
    # self (attr_ctor, type known) or a constructor PARAMETER stored on self (attr_param, the
    # passed-in wrapped object, type unknown). decorator / proxy / adapter / composite / facade
    # recognizers run on these signals.
    def _forwards(c: Dict[str, Any]) -> List[str]:
        """Methods whose body calls a method of the SAME name on the held object (pass-through)."""
        return sorted(n for n, m in c["methods"].items() if n in m.get("calls", set()))

    def _holds_receiver(cid: str, c: Dict[str, Any]) -> Optional[str]:
        ctors = {h for h in g.held_ctors(cid) if h in g.classes}
        if ctors:
            return sorted(ctors)[0]
        # a stored PARAMETER is the classic decorator/proxy construction (type stays unknown)
        for m in c["methods"].values():
            if m.get("attr_params"):
                return "param:" + ", ".join(sorted(m["attr_params"])[:2])
        return None

    # composite (L7) first: a self-typed child plus recursion is ALSO proxy-shaped, so the
    # composite label wins and the class is excluded from the wrapper family below.
    labelled: set = set()
    for cid, c in g.classes.items():
        own = c["name"]
        if own not in g.held_ctors(cid):
            continue
        recursing = sorted(n for n, m in c["methods"].items() if n in m.get("calls", set()))
        if recursing:
            out["composite"].append({"class": cid, "signals": [
                "자기 타입 자식 저장 (%s)" % own, "같은 오퍼레이션 재귀: %s" % ", ".join(recursing[:3])],
                "course": _COURSE["composite"]})
            labelled.add(cid)

    for cid, c in g.classes.items():
        if cid in labelled:
            continue
        recv = _holds_receiver(cid, c)
        if not recv:
            continue
        fwd = _forwards(c)
        # chain of responsibility (L8-2) takes precedence over the proxy shape: the receiver
        # arrives through a SETTER (a non-init method stores a constructor parameter), which is
        # the successor link, and a method forwards same-name along that link
        setter_stored = any(mname != "__init__" and m.get("attr_params")
                            for mname, m in c["methods"].items())
        if setter_stored and fwd:
            out["chain_of_responsibility"].append({"class": cid, "signals": [
                "수신자를 세터로 저장(%s)" % recv,
                "같은 이름 전달: %s" % ", ".join(fwd[:3])], "course": _COURSE["chain_of_responsibility"]})
            labelled.add(cid)
            continue
        # decorator (L12): same-name forwarding AND a base class that itself defines a forwarded
        # method (the same-interface evidence - inheritance with real behaviour, not a stub)
        qualifies = [b for b in c["bases"] if b in g.classes and any(f in g.classes[b]["methods"] for f in fwd)]
        if fwd and qualifies:
            out["decorator"].append({"class": cid, "signals": [
                "%s 상속(같은 인터페이스 구현)" % ", ".join(sorted(qualifies)),
                "수신자 저장(%s) 후 같은 이름 전달: %s" % (recv, ", ".join(fwd[:4]))],
                "course": _COURSE["decorator"]})
        else:
            # proxy (L8-2): same-name pass-through WITHOUT a qualifying base
            if fwd:
                out["proxy"].append({"class": cid, "signals": [
                    "수신자 저장(%s) 후 같은 이름 전달(동일 인터페이스 상속 없음): %s" % (recv, ", ".join(fwd[:4]))],
                    "course": _COURSE["proxy"]})
        # adapter (L6): delegates to DIFFERENTLY-NAMED methods that belong to another known class
        # (the translation) - measured as: calls landing in some other class's method set
        translated = sorted({x for m in c["methods"].values() for x in m.get("calls", set())
                             if x not in c["methods"] and x not in fwd
                             and any(x in cv["methods"] for cl, cv in g.classes.items() if cl != cid)})
        if translated:
            out["adapter"].append({"class": cid, "signals": [
                "수신자 저장(%s) 후 이름 변환 위임: %s" % (recv, ", ".join(translated[:4]))],
                "course": _COURSE["adapter"]})
        labelled.add(cid)

    # iterator (L12): __iter__ returning self + __next__ (the dunder pair, measured)
    for cid, c in g.classes.items():
        it = g.method(cid, "__iter__")
        if it is not None and _signal(it, "sig_returns_self") >= 1 and "__next__" in c["methods"]:
            out["iterator"].append({"class": cid, "signals": [
                "__iter__() returns self [O]", "__next__ defined"], "course": _COURSE["iterator"]})

    # flyweight (L8-2): a cache collection on self + a method handing out cache[key]
    for cid, c in g.classes.items():
        caches = {a for m in c["methods"].values() for a in m.get("attr_colls", set())}
        getters = [mname for mname, m in c["methods"].items() if _signal(m, "sig_returns_cache") >= 1]
        if caches and getters:
            out["flyweight"].append({"class": cid, "signals": [
                "캐시 컬렉션 저장: %s" % ", ".join(sorted(caches)[:2]),
                "캐시 원소 반환: %s()" % ", ".join(getters[:2])], "course": _COURSE["flyweight"]})

    # abstract factory (L10): one factory class constructing >=2 distinct KNOWN product classes
    for cid, c in g.classes.items():
        products = {x for m in c["methods"].values() for x in m.get("calls", set()) if x in g.classes}
        if len(products) >= 2 and len(c["methods"]) >= 2:
            out["abstract_factory"].append({"class": cid, "signals": [
                "%d개 서로 다른 제품 클래스를 생성: %s" % (len(products), ", ".join(sorted(products)[:4]))],
                "course": _COURSE["abstract_factory"]})

    # memento (L11-1): a state restore (self.x = <param>.y) + a self-replicating snapshot method
    for cid, c in g.classes.items():
        restores = [mname for mname, m in c["methods"].items() if m.get("attr_restores")]
        snapshots = [mname for mname, m in c["methods"].items() if _signal(m, "sig_clone") >= 1]
        if restores and snapshots:
            out["memento"].append({"class": cid, "signals": [
                "상태 복원(self.x = <param>.y): %s" % ", ".join(restores[:2]),
                "스냅샷 생성: %s()" % ", ".join(snapshots[:2])], "course": _COURSE["memento"]})

    # mediator (L8-1): >=2 colleagues construct and call into the ONE same central class
    for target in list(g.classes.keys()):
        tname = g.classes[target]["name"]
        colleagues = []
        for cid, c in g.classes.items():
            if cid == target:
                continue
            ctors = {h for h in g.held_ctors(cid) if h == tname}
            if not ctors:
                continue
            calls_into = any(x in (g.classes[target].get("methods") or {}) and x not in c["methods"]
                             for m in c["methods"].values() for x in m.get("calls", set()))
            if calls_into:
                colleagues.append(cid)
        if len(colleagues) >= 2:
            out["mediator"].append({"class": target, "signals": [
                "%d개 동료 클래스가 중앙 객체로 호출을 집중: %s" % (len(colleagues), ", ".join(colleagues[:4]))],
                "course": _COURSE["mediator"]})

    # bridge (L7): >=2 subclasses of ONE abstraction base, each holding a KNOWN receiver of a
    # SHARED implementor base, delegating to receiver methods - the two families measured apart
    from collections import Counter
    for base_a in list(g.classes.keys()):
        subs_a = [s for s in g.subclasses_of(g.classes[base_a]["name"]) if s != base_a]
        holders: Dict[str, Dict[str, set]] = {}
        for s in subs_a:
            held = {h for h in g.held_ctors(s) if h in g.classes}
            deleg: Dict[str, set] = {}
            for h in held:
                hm = g.classes[h].get("methods") or {}
                d = {x for m in g.classes[s]["methods"].values() for x in m.get("calls", set()) if x in hm}
                if d:
                    deleg[h] = d
            if deleg:
                holders[s] = deleg
        if len(holders) < 2:
            continue
        hb = Counter()
        for s, deleg in holders.items():
            for h in deleg:
                for b in g.classes[h]["bases"]:
                    hb[b] += 1
        common = [b for b, n in hb.items() if n >= 2 and b in g.classes]
        if common:
            hits = sorted({x for deleg in holders.values() for d in deleg.values() for x in d})
            out["bridge"].append({"class": base_a, "signals": [
                "추상 패밀리 %s 하위 %d개" % (base_a, len(holders)),
                "구현 패밀리 공통 베이스 %s" % ", ".join(common[:2]),
                "위임: %s" % ", ".join(hits[:3])], "course": _COURSE["bridge"]})
            break

    # prototype (L11-1): a method returning deepcopy(self) or self.__class__() (self-replication)
    for cid, c in g.classes.items():
        for mname, m in c["methods"].items():
            if _signal(m, "sig_clone") >= 1:
                out["prototype"].append({"class": cid, "signals": [
                    "%s() 자기 복제 반환 (deepcopy(self) 또는 self.__class__()) [O]" % mname],
                    "course": _COURSE["prototype"]})
                break

    # facade (L6): one public front method calling into >=3 distinct other classes
    for cid, c in g.classes.items():
        if cid in labelled:
            continue
        for mname, m in c["methods"].items():
            backs = {next((cl for cl, cv in g.classes.items() if cl != cid and x in cv["methods"]), None)
                     for x in m.get("calls", set())}
            backs.discard(None)
            if len(backs) >= 3:
                out["facade"].append({"class": cid, "signals": [
                    "%s()가 %d개 서브시스템의 메서드를 앞에서 호출: %s" % (mname, len(backs), ", ".join(sorted(backs)[:4]))],
                    "course": _COURSE["facade"]})
                break

    # visitor (GoF 23/23): an accept() dispatching to a visit_-prefixed callback that a
    # separate visitor class actually defines - double dispatch measured on both sides
    for cid, c in g.classes.items():
        accept = c["methods"].get("accept")
        if not accept:
            continue
        dispatched = {x for x in accept.get("calls", set()) if x.startswith("visit_")}
        if not dispatched:
            continue
        visitors = [cl for cl, cv in g.classes.items()
                    if cl != cid and any(mname.startswith("visit_") for mname in cv["methods"])]
        if visitors:
            out["visitor"].append({"class": cid, "signals": [
                "accept()가 visit_*로 이중 디스패치: %s" % ", ".join(sorted(dispatched)[:3]),
                "%d개 visitor 클래스가 visit_* 구현: %s" % (len(visitors), ", ".join(sorted(visitors)[:3]))],
                "course": _COURSE["visitor"]})

    # interpreter (GoF 23/23): an expression base whose interpret() is overridden by >=2
    # subclasses, plus a combiner class that CONSTRUCTS >=2 of those expression subclasses
    for base_a in list(g.classes.keys()):
        c = g.classes[base_a]
        if "interpret" not in c["methods"]:
            continue
        subs = [s for s in g.subclasses_of(c["name"])
                if "interpret" in g.classes[s]["methods"]]
        if len(subs) < 2:
            continue
        combiners = []
        for cid, cc in g.classes.items():
            if cid in subs or cid == base_a:
                continue
            built = {x for m in cc["methods"].values() for x in m.get("calls", set()) if x in subs}
            if len(built) >= 2:
                combiners.append(cid)
        if combiners:
            out["interpreter"].append({"class": base_a, "signals": [
                "interpret() 추상 + %d개 하위가 재정의: %s" % (len(subs), ", ".join(sorted(subs)[:3])),
                "구문 트리 조립: %s" % ", ".join(sorted(combiners)[:2])],
                "course": _COURSE["interpreter"]})

    total = sum(len(v) for v in out.values())
    return {"patterns": out, "counts": {k: len(v) for k, v in out.items()}, "candidates": total,
            "notes": notes[:20], "course_basis": "객체지향설계와 패턴 (13 lectures) — 개념 클린룸, 신호는 측정값"}


def detect_path(root: str, db_path: str) -> Dict[str, Any]:
    import os
    from .db import scan
    parent = os.path.dirname(os.path.abspath(db_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    scan(root, db_path)
    db = Db(db_path)
    try:
        return detect(db)
    finally:
        db.close()


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# 디자인 패턴 인식 — 측정 신호 기반 후보", "",
             "근거: sblo 그래프에 기록된 AST 신호(base·NotImplementedError·return self·cls(...)·attr_set·call).",
             "라벨은 후보다 — 모든 신호가 관찰되었을 때만 붙고, 근거를 함께 보고한다. (강의 기반: %s)" % res["course_basis"], ""]
    for p, cands in sorted(res["patterns"].items(), key=lambda kv: (-len(kv[1]), kv[0])):
        if not cands:
            continue
        lines.append("## %s — %d 후보 (%s)" % (p, len(cands), cands[0]["course"]))
        for c in cands[:10]:
            lines += ["- **%s**: %s" % (c["class"], "; ".join(c["signals"]))]
        if len(cands) > 10:
            lines.append("- 외 %d건" % (len(cands) - 10))
        lines.append("")
    if res.get("notes"):
        lines += ["측정되었으나 라벨링하지 않은 신호:", ""] + ["- %s" % n for n in res["notes"]]
        lines.append("")
    if not any(res["patterns"].values()):
        lines.append("- 신호로 판정된 후보 없음 (0건 — 오프라인 신호 기준, 관찰 [O])")
        lines.append("")
    lines += ["원칙(L4): 인식 결과는 리팩토링(L13)의 입력이다 — 냄새가 아니라 구조의 이름을 확인하는 것."]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    import json
    import os
    os.makedirs(out_dir, exist_ok=True)
    p1 = os.path.join(out_dir, "patterns.md")
    with open(p1, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render_md(res))
    p2 = os.path.join(out_dir, "patterns.json")
    with open(p2, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]

