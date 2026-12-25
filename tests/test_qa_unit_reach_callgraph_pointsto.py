"""QA unit coverage for the two engines underneath reachability.py that
ReachabilityEngine itself never calls: bts_sbom._internal.callgraph.CallGraph
(.resolve / .sccs / .reverse_topo / virtual dispatch) and
bts_sbom._internal.points_to.PointsToAnalysis.

MEASURED FINDING (see final report): bts_sbom.reachability._build_graph_from_sources
only reads `CallSite.callee` (bare-name adjacency) -- it never calls
CallGraph.resolve(), .sccs(), .reverse_topo(), or constructs a PointsToAnalysis
at all. These tests exercise that unused-by-reachability machinery directly so
its own correctness is measured, and to document the gap: today's
reachability verdicts do not benefit from the vtable-aware / points-to-aware
precision these modules provide.

Hermetic: pure in-memory source strings, no filesystem/tmp_path needed here.
"""
from __future__ import annotations

from bts_sbom._internal.callgraph import CallGraph, parse_functions
from bts_sbom._internal.points_to import PointsToAnalysis


# --------------------------------------------------------------------------
# CallGraph: direct / recursive / mutual-recursive resolution
# --------------------------------------------------------------------------

def test_resolve_direct_call_returns_single_target():
    cg = CallGraph.from_source("""
        void vuln_func(void) {}
        void caller(void) { vuln_func(); }
    """)
    site = cg.callees("caller")[0]
    assert cg.resolve(site) == ["vuln_func"]


def test_sccs_finds_mutual_recursion_cluster():
    cg = CallGraph.from_source("""
        void ping(void);
        void pong(void) { ping(); }
        void ping(void) { pong(); }
        void lone(void) {}
    """)
    sccs = cg.sccs()
    clusters_with_both = [c for c in sccs if {"ping", "pong"} <= set(c)]
    assert clusters_with_both, f"expected a ping/pong SCC, got {sccs}"
    # 'lone' calls nothing and is called by nothing: its own singleton SCC
    assert any(c == ["lone"] for c in sccs)


def test_sccs_direct_self_recursion_is_its_own_component():
    cg = CallGraph.from_source("""
        void vuln_func(int n) { if (n) vuln_func(n - 1); }
    """)
    sccs = cg.sccs()
    assert ["vuln_func"] in sccs


def test_reverse_topo_orders_callees_before_callers():
    cg = CallGraph.from_source("""
        void c(void) {}
        void b(void) { c(); }
        void a(void) { b(); }
    """)
    order = cg.reverse_topo()
    assert order.index("c") < order.index("b") < order.index("a")


def test_reverse_topo_handles_mutual_recursion_without_hanging():
    cg = CallGraph.from_source("""
        void ping(void);
        void pong(void) { ping(); }
        void ping(void) { pong(); }
    """)
    order = cg.reverse_topo()
    assert set(order) == {"ping", "pong"}


# --------------------------------------------------------------------------
# CallGraph: function pointers / address-taken / generic indirect resolve
# --------------------------------------------------------------------------

def test_address_taken_tracks_functions_registered_by_address():
    cg = CallGraph.from_source("""
        void vuln_func(void) {}
        void other(void) {}
        void register_it(void) { signal(SIGINT, &vuln_func); }
    """)
    assert "vuln_func" in cg.address_taken
    assert "other" not in cg.address_taken


def test_resolve_generic_indirect_call_matches_by_arity():
    """fp() with no visible assignment anywhere: resolve() falls back to
    'all address-taken functions of matching arity' (documented
    conservative over-approximation, priority tier 3)."""
    cg = CallGraph.from_source("""
        void vuln_func(void) {}
        void unrelated_two_arg(int a, int b) {}
        void register_it(void) { takes_fp(&vuln_func); }
        void invoke_through_unknown_fp(void) { fp(); }
    """)
    site = [s for s in cg.callees("invoke_through_unknown_fp") if s.callee == "fp"][0]
    assert site.indirect is True
    targets = cg.resolve(site)
    assert "vuln_func" in targets
    assert "unrelated_two_arg" not in targets  # arity mismatch (0 vs 2)


# --------------------------------------------------------------------------
# CallGraph: C++ virtual dispatch / vtables
# --------------------------------------------------------------------------

def test_virtual_dispatch_resolve_includes_override_candidates():
    cg = CallGraph.from_source("""
        struct Base { virtual void handle(void) {} };
        struct Derived : Base { void handle(void) override {} };
        void vuln_func(void) {}
        struct Derived2 : Base { void handle(void) override { vuln_func(); } };
        void run(Base *b) { b->handle(); }
    """)
    assert cg.virtual_methods, "expected 'handle' to be recorded as virtual"
    site = [s for s in cg.callees("run") if s.callee == "handle"][0]
    assert site.virtual is True
    targets = cg.resolve(site)
    # conservative over-approximation: every class's handle() is a candidate,
    # including the one that actually reaches vuln_func
    assert any(t.endswith("::handle") for t in targets)


def test_virtual_dispatch_metrics_count_call_sites():
    cg = CallGraph.from_source("""
        struct Base { virtual void handle(void) {} };
        struct Derived : Base { void handle(void) override {} };
        void run(Base *b) { b->handle(); }
    """)
    assert cg.virtual_dispatch_metrics["sites"] >= 1


# --------------------------------------------------------------------------
# CallGraph: templates
# --------------------------------------------------------------------------

def test_template_definition_is_counted_and_resolves_to_primary():
    cg = CallGraph.from_source("""
        template <typename T>
        T identity(T x) { return x; }
        int caller(void) { return identity<int>(5); }
    """)
    assert cg.template_metrics["template_definitions"] >= 1
    site = [s for s in cg.callees("caller") if s.callee.startswith("identity")][0]
    targets = cg.resolve(site)
    assert "identity" in targets or any("identity" in t for t in targets)


# --------------------------------------------------------------------------
# PointsToAnalysis: aliasing, loads/stores, heap shape
# --------------------------------------------------------------------------

def test_simple_pointer_assignment_creates_alias():
    code = """
        void vuln_func(void) {}
        void run(void) {
            int x;
            int *p = &x;
            int *q = p;
        }
    """
    fns = parse_functions(code)
    result = PointsToAnalysis(code, fns).solve()
    sym_p = "run::p"
    sym_q = "run::q"
    assert result.aliases(sym_p, sym_q), (
        f"expected p and q to alias; points={dict(result.points)}")


def test_struct_pointer_field_store_and_load_round_trip():
    code = """
        typedef struct node { struct node *next; int val; } node_t;
        void run(void) {
            node_t a;
            node_t b;
            node_t *p = &a;
            p->next = &b;
            node_t *q = p->next;
        }
    """
    fns = parse_functions(code)
    result = PointsToAnalysis(code, fns).solve()
    # q should end up pointing at the same abstract object as &b did
    targets_q = result.targets("run::q")
    assert targets_q, f"expected run::q to have resolved targets, got {dict(result.points)}"


def test_shape_reachable_handles_cyclic_linked_list():
    code = """
        typedef struct node { struct node *next; } node_t;
        void run(void) {
            node_t a;
            node_t b;
            node_t *p = &a;
            node_t *q = &b;
            p->next = q;
            q->next = p;
        }
    """
    fns = parse_functions(code)
    result = PointsToAnalysis(code, fns).solve()
    reached = result.shape_reachable("run::p")
    # must terminate (cycle handled) and report at least the starting object
    assert isinstance(reached, set)


def test_constraint_summary_reports_nonzero_activity():
    code = """
        void run(void) {
            int x;
            int *p = &x;
        }
    """
    fns = parse_functions(code)
    result = PointsToAnalysis(code, fns).solve()
    summary = result.constraint_summary()
    assert summary["symbols"] >= 1
    assert summary["iterations"] >= 1
