"""Dependency-graph algorithms for the sblo lane.

Algorithm CONTRACT reimplemented from SciTools Understand's shipped Python library
(``plugins/Shared/und_lib/graph_algorithms.py`` — sccList/condense/layers/reachability, analysed in
REA round 1-6, 2026-11-29). Rewritten from scratch for bts-sbom (no copied code): iterative Tarjan
(Python recursion limit survives deep call graphs), components in reverse topological order, a
condensation graph between components, topological LAYERS of the condensed DAG (Understand's
"Dependency Layers" automatic architecture), and bounded reachability. Nodes must be hashable.
"""
from __future__ import annotations

from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple


def scc_list(successor: Callable[[object], Iterable], roots: Iterable,
             condensed: bool = False) -> Tuple[List[Set], Dict[int, Set[int]]]:
    """Strongly connected components reachable from roots (iterative Tarjan).

    Returns (components, cond). Components are sets listed in reverse topological order — a component
    comes before any component that points to it. ``cond`` maps a component index to the set of
    component indices it points to, and is built only when ``condensed`` is truthy."""
    index = 0
    indices: Dict[object, int] = {}
    low: Dict[object, int] = {}
    stack: List[object] = []
    on_stack: Set[object] = set()
    components: List[Set] = []

    for root in roots:
        if root in indices:
            continue
        indices[root] = low[root] = index
        index += 1
        stack.append(root)
        on_stack.add(root)
        work = [(root, iter(successor(root)))]
        while work:
            node, succ = work[-1]
            descended = False
            for to_node in succ:
                if to_node not in indices:
                    indices[to_node] = low[to_node] = index
                    index += 1
                    stack.append(to_node)
                    on_stack.add(to_node)
                    work.append((to_node, iter(successor(to_node))))
                    descended = True
                    break
                if to_node in on_stack:
                    low[node] = min(low[node], indices[to_node])
            if descended:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == indices[node]:
                comp: Set = set()
                while True:
                    n = stack.pop()
                    on_stack.discard(n)
                    comp.add(n)
                    if n == node:
                        break
                components.append(comp)

    cond: Dict[int, Set[int]] = {}
    if condensed:
        comp_of: Dict[object, int] = {}
        for i, comp in enumerate(components):
            for n in comp:
                comp_of[n] = i
        for i, comp in enumerate(components):
            for n in comp:
                for to_node in successor(n):
                    j = comp_of.get(to_node)
                    if j is not None and j != i:
                        cond.setdefault(i, set()).add(j)
    return components, cond


def condense_layers(cond: Dict[int, Set[int]], all_indices: Optional[Set[int]] = None) -> List[List[int]]:
    """Topological layers of the condensed DAG, LEAF FIRST: layer 0 = components that depend on
    nothing in the condensation, each next layer only adds components whose dependencies are all
    placed. Understand's "Dependency Layers" automatic architecture (cycles are single condensed
    nodes, so they land in exactly one layer)."""
    if not cond:
        return []
    indices: Set[int] = set(cond)
    for dsts in cond.values():
        indices |= set(dsts)                                 # pure leaves appear only as destinations
    if all_indices:
        indices |= set(all_indices)                          # isolated components: cond says nothing about them
    out_of: Dict[int, List[int]] = {}
    pending: Dict[int, int] = {i: len(cond.get(i, ())) for i in indices}   # out-degree (leaf = 0)
    for src, dsts in cond.items():
        for d in dsts:
            out_of.setdefault(d, []).append(src)
    layers: List[List[int]] = []
    placed: Set[int] = set()
    ready = sorted(i for i, n in pending.items() if n == 0)
    while ready:
        layers.append(ready)
        placed |= set(ready)
        nxt: List[int] = []
        for done in ready:
            for dependee in out_of.get(done, ()):
                if dependee in placed:
                    continue
                pending[dependee] = pending.get(dependee, 0) - 1
                if pending.get(dependee, 0) == 0:
                    nxt.append(dependee)
        ready = sorted(set(nxt))
    leftovers = sorted(set(pending) - placed)
    if leftovers:
        layers.append(leftovers)
    return layers


def reachable(successor: Callable[[object], Iterable], start: object, max_nodes: int = 5000) -> Set:
    """Bounded forward reachability from ``start`` (transitive closure of one node)."""
    seen: Set = set()
    frontier = [start]
    while frontier and len(seen) < max_nodes:
        node = frontier.pop()
        for nxt in successor(node):
            if nxt not in seen:
                seen.add(nxt)
                frontier.append(nxt)
    return seen
