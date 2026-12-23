"""MCP server for bts-sbom (MetaNet books: MCP Engineering Handbook + AI Agents with MCP; brief-5 G2).

Model Context Protocol over stdio, JSON-RPC 2.0, stdlib only. The server exposes the SAME capabilities the
HTTP API exposes - tools delegate to existing modules (no second implementation to drift):

  engine_status    -> engine + evidence + book-library + LLM summary (read-only)
  book_search      -> the serve-time book index (books.books_index-style, kind="books" chunks)
  project_overview -> the chat "overview" tool over one analysed project
  chat_ask         -> chat.Chatbot.ask in its read-only form (no analysis / no patch)
  nl2sql           -> the local OSV database in natural language (read-only SELECT, 4-state result)
  run_scan         -> pipeline.run_project on one source (read/record only, no patch); reports stage
                      progress as notifications/progress when the call carries _meta.progressToken

Wire discipline: one JSON-RPC message per line on stdin, one response line per request on stdout, and
NOTHING else is ever written to stdout (a stray print corrupts the protocol). Tool errors travel to the
model as ``result.isError`` + a message - never as a swallowed exception (the 4-state philosophy).
Protocol errors use the standard JSON-RPC codes (-32601 method not found, -32602 invalid params, -32700 parse).

Operator gate (C40): an MCP caller's chat_ask/run_scan ``use_llm=true`` only reaches the server's own LLM
key when the operator sets BTS_SBOM_MCP_ALLOW_LLM=1 - otherwise the call answers deterministically (RAG-only
/ template-only) and says so in ``llm_note``, making 0 outbound LLM calls. No connected MCP client implements
sampling yet, so the server holding its own key (gated) is the pragmatic default rather than MCP sampling.

Usage:  python -m bts_sbom_app --root <repo> mcp            (a client spawns this; it is not interactive)
"""
from __future__ import annotations

import concurrent.futures
import datetime
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import __version__, agent_guard, books as booksmod, chat as chatmod, evals, mcp_host as mcp_host_mod
from .cli import evidence_chunks, load_projects
from .util import clip

_MCP_TIMEOUT = float(os.environ.get("BTS_SBOM_MCP_TIMEOUT", "0") or 0)   # C58: per-call wall budget (0 = off)
_TOOL_STATS: Dict[str, Dict[str, int]] = {}                              # C58: per-tool calls and errors, in-memory


def _audit(s: Session, name: str, args: Any, t0: float, outcome: str, err_head: str) -> None:
    """One audit line per MCP tool call (C58): what ran, how long it took, how it ended - and the per-tool error
    counter a spiking error rate needs. The audit never carries argument VALUES (they are caller data): the keys
    only, plus the outcome. A failed audit write is reported in the stats, never raised into the session."""
    d = round((time.monotonic() - t0) * 1000)
    st = _TOOL_STATS.setdefault(name, {"calls": 0, "errors": 0})
    st["calls"] += 1
    if outcome != "ok":
        st["errors"] += 1
    try:
        path = os.path.join(s.evidence, "mcp_audit.jsonl")
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps({"at": datetime.datetime.now().isoformat(timespec="seconds"), "tool": name,
                                 "arg_keys": sorted(args.keys()) if isinstance(args, dict) else [],
                                 "duration_ms": d, "outcome": outcome,
                                 "error_head": err_head or None}, ensure_ascii=False) + "\n")
    except OSError:
        st.setdefault("audit_write_errors", 0)
        st["audit_write_errors"] += 1


def tool_stats() -> Dict[str, Dict[str, int]]:
    """The per-tool counters (C58): calls, errors, error rate - the input to 'this tool has started failing'."""
    return {k: dict(v, error_rate=round(v["errors"] / v["calls"], 3) if v["calls"] else None) for k, v in sorted(_TOOL_STATS.items())}

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "bts-sbom"

#: C40 operator gate - set to "1" to let chat_ask/run_scan use_llm=true reach the server's own LLM key over MCP.
ALLOW_LLM_ENV = "BTS_SBOM_MCP_ALLOW_LLM"

TOOL_DEFS: List[Dict[str, Any]] = [
    {"name": "engine_status", "description": "Engine version, evidence folder, book-library totals and LLM connection summary (read-only).",
     "inputSchema": {"type": "object", "properties": {}, "required": []}},
    {"name": "book_search", "description": "Search the local architecture/AI book knowledge base; returns book, heading, snippet, scores.",
     "inputSchema": {"type": "object", "properties": {"q": {"type": "string", "description": "topic, book title or question"},
                                                      "k": {"type": "integer", "minimum": 1, "maximum": 10}},
                     "required": ["q"]}},
    {"name": "project_overview", "description": "Vulnerability / component / license overview of one analysed project.",
     "inputSchema": {"type": "object", "properties": {"project": {"type": "string", "description": "project id as shown by engine_status"}},
                     "required": ["project"]}},
    {"name": "chat_ask", "description": "Ask a grounded question about an analysed project or the book library; answers cite their source.",
     "inputSchema": {"type": "object", "properties": {"question": {"type": "string"},
                                                      "project": {"type": "string"},
                                                      "use_llm": {"type": "boolean"}},
                     "required": ["question"]}},
    {"name": "nl2sql", "description": "Ask the local OSV vulnerability database in natural language; read-only SELECT, capped rows, 4-state result (success/empty_result/partial_result/access_failure).",
     "inputSchema": {"type": "object", "properties": {"q": {"type": "string",
                                                            "description": "natural-language question over the vulns/pkg_map tables (see bts://nl2sql/catalog)"}},
                     "required": ["q"]}},
    {"name": "run_scan", "description": "Analyse one project (SBOM, licenses, vulnerabilities, remediation plan) and record it to the evidence folder; read/record only, no patch is applied. When the call carries _meta.progressToken, emits one notifications/progress message per completed pipeline stage before the final result.",
     "inputSchema": {"type": "object", "properties": {"source": {"type": "string", "description": "git URL, owner/repo or local folder to analyse"},
                                                      "offline": {"type": "boolean", "description": "skip network license/vulnerability lookups (default false)"},
                                                      "use_llm": {"type": "boolean",
                                                                 "description": "use the server-side LLM for the AI-proposal stage; gated like chat_ask by BTS_SBOM_MCP_ALLOW_LLM"}},
                     "required": ["source"]}},
    {"name": "sblo_list_bom", "description": "List components in an sblo graph database with their SBOM risk fields. Do NOT use this to walk dependencies one hop at a time - use sblo_find_dependencies for the transitively resolved graph.",
     "inputSchema": {"type": "object", "properties": {"db": {"type": "string", "description": "path to the .sblo SQLite database"}, "limit": {"type": "integer", "default": 50}}, "required": ["db"]}},
    {"name": "sblo_search_components", "description": "Find components or entities in an sblo database by name substring (components first, then entities by kind). Do NOT use it to find subclasses or dependents - use sblo_find_dependencies with direction=dependsby.",
     "inputSchema": {"type": "object", "properties": {"db": {"type": "string"}, "q": {"type": "string", "description": "name substring"}, "kind": {"type": "string", "description": "optional kind filter, e.g. 'py function'"}}, "required": ["db", "q"]}},
    {"name": "sblo_find_dependencies", "description": "The resolved dependency graph of one component: forward (what it depends on) and reverse (who depends on it, the callby direction), with depth cap. For subclasses use ref_kind=derive mentally - sblo graphs are file-level.",
     "inputSchema": {"type": "object", "properties": {"db": {"type": "string"}, "component": {"type": "string", "description": "file path or component name"}, "direction": {"type": "string", "enum": ["depends", "dependsby"], "default": "depends"}, "depth": {"type": "integer", "default": 1, "maximum": 5}}, "required": ["db", "component"]}},
    {"name": "sblo_cycles_layers", "description": "Supply-chain architecture view: the dependency CYCLES (SCC groups - a cycle is a ship-blocker risk) and the layer assignment (leaf-first) of an sblo database. Do NOT recompute cycles by walking sblo_find_dependencies repeatedly - this reads the precomputed engine result.",
     "inputSchema": {"type": "object", "properties": {"db": {"type": "string"}}, "required": ["db"]}},
    {"name": "sblo_get_provenance", "description": "Git provenance of one component: authors, commit count, last hash and ISO date, days since last modification (the code-age metric). Components outside a git repo report the absence instead of zeroes.",
     "inputSchema": {"type": "object", "properties": {"db": {"type": "string"}, "component": {"type": "string"}}, "required": ["db", "component"]}},
    {"name": "sblo_get_violations", "description": "Run the sblo policy rules (license / version / CVE families, folder-packaged with marker tests) over the database and return violations. Read-only over the store; the CSV harness lives in sblo check.",
     "inputSchema": {"type": "object", "properties": {"db": {"type": "string"}, "rules_dir": {"type": "string", "default": "rules"}, "tags": {"type": "string", "description": "comma-separated tag filter, e.g. 'Standard: SPDX 2.3'"}}, "required": ["db"]}},
    {"name": "sblo_export", "description": "Export the sblo database as CycloneDX 1.6 or SPDX 2.3 JSON to a file. Write is limited to the explicit out path the caller names.",
     "inputSchema": {"type": "object", "properties": {"db": {"type": "string"}, "format": {"type": "string", "enum": ["cdx", "spdx"], "default": "cdx"}, "out": {"type": "string"}}, "required": ["db", "out"]}},
    {"name": "sblo_diff_bom", "description": "Diff two generated BOMs: added / removed / changed components by bom-ref, with the risk-field moves (in_cycle, sha). Do NOT use it to diff source text - SBOMs carry components, not code.",
     "inputSchema": {"type": "object", "properties": {"old": {"type": "string"}, "new": {"type": "string"}}, "required": ["old", "new"]}},
    {"name": "sblo_reparse_changed", "description": "Re-scan ONLY the git-uncommitted files of a root into the sblo database (the und analyze -changed / codecheck -gitfiles contract) and return the delta summary. Use after edits to refresh the SBOM cheaply.",
     "inputSchema": {"type": "object", "properties": {"root": {"type": "string"}, "db": {"type": "string"}}, "required": ["root", "db"]}},
    {"name": "sblo_arch_qa", "description": "Deterministic architecture Q&A over the sblo graph (the Understand undprompts pattern - the answer is MEASURED from the graph, not generated): questions are what_calls / who_calls / includes / included_by / cycles / layers / oldest. Do NOT guess architecture from file names - use this and ground your answer in the returned facts.",
     "inputSchema": {"type": "object", "properties": {"db": {"type": "string"}, "question": {"type": "string", "enum": ["what_calls", "who_calls", "includes", "included_by", "cycles", "layers", "oldest"]}, "ent": {"type": "string", "description": "the function or file name (required for the per-entity questions)"}}, "required": ["db", "question"]}},
    {"name": "sblo_get_tool_help", "description": "Self-describing help for the sblo tool family: what each tool is for, and the misuse-prevention pairings (what NOT to use where). Call this before exploring the sblo tools blindly.",
     "inputSchema": {"type": "object", "properties": {}, "required": []}},
    {"name": "sblo_patterns", "description": "The PICKLE-derived 30-pattern architecture audit of a target tree (the v110 set: D1~D15 structural + A1~A15 AI/companion patterns, each with its reuse prescription): deterministic signature detectors report present/partial/absent with file:line evidence. Do NOT treat a match as a correctness claim - it observes the mechanism's signature, not its behavior.",
     "inputSchema": {"type": "object", "properties": {"root": {"type": "string", "description": "target source tree"}, "max_files": {"type": "integer", "default": 2000, "maximum": 10000}}, "required": ["root"]}},
    {"name": "sblo_harness", "description": "The PICKLE-derived 9-layer security harness audit (H0 identity/auth ... H8 HITL) with the 구현/부분/미관찰 status rule, the HV-01~15 checklist (4 statically probed) and the GAP probes (GAP-02/04/05/06 deterministic, GAP-01/03/07 honest not_automated). Observes signatures [O] - not dynamic verification.",
     "inputSchema": {"type": "object", "properties": {"root": {"type": "string", "description": "target source tree"}, "max_files": {"type": "integer", "default": 2000, "maximum": 10000}}, "required": ["root"]}},
    {"name": "extension_points", "description": "Our own extension-point registry (the PICKLE E1~E6 MECE taxonomy + 5-stage verification gate model applied to THIS tool): the six loadable-content axes, which are externally supplied vs code-defined, each one's verification gate, and live fail-closed probes (a corrupt rules folder / policy layer / LLM config must be refused by name, never half-loaded). Read-only self-description.",
     "inputSchema": {"type": "object", "properties": {"verify": {"type": "boolean", "default": True, "description": "also run the live fail-closed probes"}}, "required": []}},
    {"name": "sblo_clones", "description": "Line-run clone detection over a target tree (the Understand und_lib duplicates.py algorithm reimplemented clean-room): normalized-line runs (comments/blanks dropped, whitespace collapsed) of >= min_lines duplicated at >= 2 start locations, each group carrying length, weight (location count) and file:line locations. Do NOT read it as proof of plagiarism - duplicated idioms are normal; use it to find copy-paste drift.",
     "inputSchema": {"type": "object", "properties": {"root": {"type": "string", "description": "target source tree"}, "min_lines": {"type": "integer", "default": 5, "minimum": 3}, "max_files": {"type": "integer", "default": 2000, "maximum": 10000}}, "required": ["root"]}},
    {"name": "duet_run", "description": "The duet agent (the Claude Code two-role pattern adopted): a PLANNER decomposes your SBOM task into a JSON plan of tool calls, a WORKER executes each step through the real tool surface (every step passes the capability slot gate), the planner reviews and may replan once. A mutating step is refused without an approval token (fail-closed HITL). Every step lands in the monotonic evidence ledger. Needs a configured LLM; otherwise a named LLMUnavailable error.",
     "inputSchema": {"type": "object", "properties": {"task": {"type": "string", "description": "the SBOM task in natural language"}, "root": {"type": "string", "description": "the target tree most steps will take"}, "max_steps": {"type": "integer", "default": 6, "maximum": 12}}, "required": ["task"]}},
]


RESOURCES: List[Dict[str, Any]] = [
    {"uri": "bts://tools/catalog", "name": "Tool catalog", "mimeType": "application/json",
     "description": "Every chat tool with its argument contract (chat.TOOL_CATALOG) - the dictionary an orchestrator reads before calling."},
    {"uri": "bts://agent/card", "name": "Agent card", "mimeType": "application/json",
     "description": "The A2A-style skill/gate declaration (same JSON as GET /api/agent-card)."},
    {"uri": "bts://books/notes-index", "name": "Distilled book notes index", "mimeType": "application/json",
     "description": "The knowledge_books/ distilled notes (our own synthesis) - titles only; read notes via the book_search tool or the files themselves."},
    {"uri": "bts://nl2sql/catalog", "name": "NL2SQL catalog", "mimeType": "application/json",
     "description": "The local OSV database catalog (nl2sql.CATALOG): tables, columns and example metrics - what a generated SELECT may read."},
]


def _resource_text(s: Session, uri: str) -> str:
    if uri == "bts://tools/catalog":
        return json.dumps(chatmod.TOOL_CATALOG, ensure_ascii=False, indent=1, default=str)
    if uri == "bts://agent/card":
        from .server import agent_card                     # lazy: keep mcp_server importable without the HTTP stack
        return json.dumps(agent_card(None), ensure_ascii=False, indent=1, default=str)
    if uri == "bts://books/notes-index":
        d = os.path.join(s.root, booksmod.NOTES_DIR)
        rows = []
        for fn in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            if fn.endswith(".md"):
                head = ""
                try:
                    with open(os.path.join(d, fn), "r", encoding="utf-8") as fh:
                        head = fh.readline().lstrip("# ").strip()[:120]
                except OSError:
                    head = ""
                rows.append({"file": "knowledge_books/" + fn, "title": head})
        return json.dumps({"count": len(rows), "notes": rows}, ensure_ascii=False, indent=1)
    if uri == "bts://nl2sql/catalog":
        from . import nl2sql as nl2sqlmod
        return json.dumps(nl2sqlmod.CATALOG, ensure_ascii=False, indent=1, default=str)
    raise KeyError(uri)


class Session:
    """Lazy per-process state: nothing is loaded until a tool actually needs it (an MCP client may only ever call one)."""

    def __init__(self, root: str, evidence: Optional[str] = None) -> None:
        self.root = root
        self.evidence = evidence or os.path.join(root, "evidence", "runs")
        self._books_dir = booksmod.books_dir(os.path.join(root, "evidence"))
        self._index: Any = None
        self._projects: Optional[Dict[str, Dict[str, Any]]] = None
        self._bot: Optional[chatmod.Chatbot] = None
        self._llm_client: Any = None

    def _projects_map(self) -> Dict[str, Dict[str, Any]]:
        if self._projects is None:
            self._projects = load_projects(self.evidence)
        return self._projects

    def _client(self) -> Any:
        """Lazy ChatClient from the operator's env/config - built once per session. Whether an MCP caller's
        use_llm=true actually reaches it is a separate, per-call gate (C40: see ``_gated_client``)."""
        if self._llm_client is None:
            from .llm import ChatClient, LLMUnavailable
            ledger = os.path.join(self.root, "evidence", ".llm_ledger.json")
            client = ChatClient.from_env(ledger=ledger)     # env vars first, exactly like the HTTP server's State
            if not client.available:
                cfgp = os.path.join(self.root, "evidence", ".llm_config.json")
                if os.path.exists(cfgp):                    # the saved console config (azure_* or exaone keys) next
                    os.environ["BTS_SBOM_LLM_CONFIG"] = cfgp
                    client = ChatClient.from_env(ledger=ledger)
            self._llm_client = client
        return self._llm_client

    def osv_db_path(self) -> str:
        """The local OSV database for the nl2sql/run_scan tools (same resolution as server.State.db_path)."""
        return os.environ.get("BTS_SBOM_OSV_DB_PATH") or os.path.join(self.root, "bts_sbom_osv_local.db")

    def bot(self) -> chatmod.Chatbot:
        if self._bot is None:
            client = self._client()
            pm = self._projects_map()
            self._bot = chatmod.Chatbot(evals.build_index(self.root, evidence_chunks(pm) + booksmod.load_notes(self.root)),
                                        pm, client if client.available else None, None, {}, books=self._books_index())
        return self._bot

    def _books_index(self) -> Any:
        if self._index is None:
            self._index = evals.build_index(self.root, booksmod.load_chunks(self._books_dir) + booksmod.load_notes(self.root))
        return self._index


def _reg_summary(s: Session) -> Dict[str, Any]:
    reg = booksmod.load_registry(s._books_dir)
    if not reg:
        return {"built": False, "hint": "run: bts-sbom-app books <folder>"}
    t = reg.get("totals", {})
    return {"built": True, "built_at": reg.get("built_at"), "files": t.get("files"), "ok": t.get("ok"),
            "duplicates": t.get("duplicates"), "sections": t.get("sections"), "chars": t.get("chars")}


def _gated_client(s: Session, requested_llm: bool) -> Tuple[Any, bool, str]:
    """C40: an MCP caller's use_llm=true only reaches the server's own LLM key when the operator set
    BTS_SBOM_MCP_ALLOW_LLM=1; otherwise the call is forced deterministic and the reason travels in the
    returned note. Returns ``(client_or_None, effective_use_llm, gate_note)``."""
    allowed = os.environ.get(ALLOW_LLM_ENV) == "1"
    if requested_llm and not allowed:
        return None, False, ("MCP operator gate: %s is not set to 1, so this call answered deterministically "
                             "(no server-side LLM key used) - 0 outbound LLM calls" % ALLOW_LLM_ENV)
    if not requested_llm:
        return None, False, ""
    client = s._client()
    ok = bool(client is not None and client.available)
    return (client if ok else None), ok, ""


#: C46 - the product's own 7 canned evaluation questions (quality.REQUIRED_ELEMENTS), read-only, turned into
#: MCP prompt templates. Built at call time (not hardcoded here) so the two never drift apart.
_PROMPT_ARG = {"name": "project", "description": "project id as shown by engine_status", "required": True}


def _prompt_catalog() -> List[Tuple[str, Dict[str, Any]]]:
    from . import quality as qualitymod
    total = len(qualitymod.REQUIRED_ELEMENTS)
    out: List[Tuple[str, Dict[str, Any]]] = []
    for i, (question, elements) in enumerate(qualitymod.REQUIRED_ELEMENTS.items(), start=1):
        name = "canned_question_%d" % i
        fp = hashlib.sha256(question.encode("utf-8")).hexdigest()[:12]
        out.append((name, {
            "description": "Canned product evaluation question %d of %d (quality.REQUIRED_ELEMENTS); a correct "
                           "answer names %d required element(s)." % (i, total, len(elements)),
            "arguments": [dict(_PROMPT_ARG)],
            "question": question,
            "fingerprint": fp,
        }))
    return out


def _render_prompt(entry: Dict[str, Any], args: Dict[str, Any]) -> str:
    return "project={project}: {question}".format(project=args["project"], question=entry["question"])


def _tool_result(s: Session, name: str, args: Dict[str, Any], notify: Optional[Callable[[Dict[str, Any]], None]] = None,
                 progress_token: Any = None) -> Dict[str, Any]:
    _blocked = agent_guard.gate(name)                           # the ja.g slot gate (GAP-06 closed here too)
    if _blocked is not None:
        return _blocked
    if name == "extension_points":
        from . import extension_registry
        inv = extension_registry.inventory()
        if args.get("verify", True):
            inv["verify_gates"] = extension_registry.verify_gates()
        return inv
    if name == "engine_status":
        from . import __version__ as v
        cfg = os.path.join(s.root, "evidence", ".llm_config.json")
        return {"engine": "bts_sbom " + v, "evidence": s.evidence,
                "projects": sorted(s._projects_map()), "books": _reg_summary(s),
                "llm_configured": os.path.exists(cfg), "mcp": {"name": SERVER_NAME, "version": v}}
    if name == "book_search":
        q = str(args.get("q") or "").strip()
        if not q:
            raise ValueError("q is required")
        k = max(1, min(int(args.get("k") or 5), 10))
        idx = s._books_index()
        res = idx.search(q, k=k) if idx is not None else {}
        out = []
        for r in (res.get("results") or [])[:k]:
            ch = r["chunk"]
            m = ch.get("meta") or {}
            out.append({"book": m.get("book") or "", "heading": ch.get("heading") or "", "format": m.get("format") or "",
                        "snippet": clip(" ".join(str(ch["text"]).split()), 240), "rrf": r["rrf"]})
        found = bool(res.get("found"))
        return {"found": found, "results": out,
                "note": "" if found else "no confident passage (below the found threshold)"
                                         " - listed results, if any, are the closest matches, not a confirmed answer"}
    if name == "project_overview":
        name_arg = str(args.get("project") or "")
        rec = s._projects_map().get(name_arg)
        if rec is None:
            raise ValueError("unknown project %r; known: %s" % (name_arg, ", ".join(sorted(s._projects_map())) or "none"))
        lines = []
        for p in chatmod.run_tool(rec, "overview", {}, s._projects_map()):
            lines.extend(p.get("lines") or [])
        return {"project": name_arg, "lines": lines[:40]}
    if name == "chat_ask":
        question = str(args.get("question") or "").strip()
        if not question:
            raise ValueError("question is required")
        requested_llm = bool(args.get("use_llm"))
        _, effective_llm, gate_note = _gated_client(s, requested_llm)
        res = s.bot().ask(question, project=args.get("project") or None, use_llm=effective_llm)
        llm_note = res.get("llm_note") or ""
        if gate_note:
            llm_note = gate_note + ((" | " + llm_note) if llm_note else "")
        return {"found": res.get("found"), "answer": res.get("answer"), "answer_source": res.get("answer_source"),
                "citation_accuracy": res.get("citation_accuracy"), "tools": res.get("tools"),
                "llm_note": llm_note}
    if name == "nl2sql":
        q = str(args.get("q") or "").strip()
        if not q:
            raise ValueError("q is required")
        from . import nl2sql as nl2sqlmod
        dbp = s.osv_db_path()
        if not os.path.exists(dbp):
            return {"question": q, "status": nl2sqlmod.STATE_ACCESS, "rows": [], "sql": None,
                    "note": "the local OSV database is not present on this machine - build it first "
                           "(bts_sbom osvscanner) and check BTS_SBOM_OSV_DB_PATH (looked at %s)" % dbp}
        res = nl2sqlmod.answer(q, db_path=dbp)
        return {"question": q, "status": res.get("status"), "sql": res.get("sql"), "rows": res.get("rows"),
                "source": res.get("source"), "attempts": res.get("attempts"),
                "truncated": bool(res.get("truncated")), "error": res.get("error"),
                "clarification_needed": res.get("clarification_needed")}
    if name == "run_scan":
        source = str(args.get("source") or "").strip()
        if not source:
            raise ValueError("source is required")
        from . import pipeline as pipelinemod
        requested_llm = bool(args.get("use_llm"))
        client, effective_llm, gate_note = _gated_client(s, requested_llm)
        emit_token = progress_token if (notify is not None and progress_token is not None) else None
        count = [0]

        def _emit(event_type: str, stage_name: str, **fields: Any) -> None:
            if emit_token is None or event_type != "step_end":
                return
            count[0] += 1
            ok = bool(fields.get("ok"))
            seconds = float(fields.get("seconds") or 0.0)
            msg = "stage %s %s (%.2fs)" % (stage_name, "ok" if ok else "failed", seconds)
            notify({"jsonrpc": "2.0", "method": "notifications/progress",
                   "params": {"progressToken": emit_token, "progress": count[0], "message": msg}})

        work_root = tempfile.mkdtemp(prefix="bts_sbom_mcp_work_")
        try:
            rec = pipelinemod.run_project(source, work_root=work_root, out_dir=s.evidence,
                                          offline=bool(args.get("offline")), use_llm=effective_llm, client=client,
                                          cache_dir=os.path.join(s.root, "evidence", "cache"),
                                          progress=_emit if emit_token is not None else None)
        finally:
            shutil.rmtree(work_root, ignore_errors=True)
        if rec.get("error"):
            raise ValueError("scan failed: %s" % rec["error"])
        s._projects = None                       # invalidate: the next project_overview/chat_ask call re-reads the new record from disk
        s._bot = None
        out: Dict[str, Any] = {"project": rec.get("name"), "elapsed_s": rec.get("elapsed_s"),
                               "components": len(rec.get("components") or []), "vulns": len(rec.get("vulns") or []),
                               "severity_counts": pipelinemod.severity_counts(rec.get("vulns") or []),
                               "stage_errors": rec.get("stage_errors") or {}, "progress_events": count[0]}
        if gate_note:
            out["llm_note"] = gate_note
        return out
    # ── sblo tools (the build-based SBOM subsystem; the undmcp contract adopted) ──
    if name.startswith("sblo_"):
        import time as _t
        if name == "sblo_get_tool_help":
            return {"tools": [{"name": t["name"], "description": t["description"],
                               "grade": agent_guard.grade_of(t["name"]),
                               "bundle": agent_guard.bundle_of(t["name"])} for t in TOOL_DEFS
                              if t["name"].startswith("sblo_")],
                    "note": "misuse-prevention guidance lives in each description - read it before calling"}
        dbp = str(args.get("db") or "")
        if name == "duet_run":
            from . import duet
            task = str(args.get("task") or "").strip()
            if not task:
                raise ValueError("task is required (the duet plans and executes it)")
            client = s.client
            if client is None or not getattr(client, "available", False):
                from .llm import ChatClient
                client = ChatClient.from_env()
            if not getattr(client, "available", False):
                raise LLMUnavailable("the duet needs a configured LLM (set BTS_SBOM_LLM_MOCK=1 for the offline echo provider)")
            root = str(args.get("root") or ".")
            max_steps = max(2, min(int(args.get("max_steps") or 6), 12))
            runner = duet.default_runner(s)
            d = duet.DuetRunner(client, runner, s.evidence, max_steps=max_steps)
            return d.run(task, replan_prompt="The target tree for read tools is: %s" % root)
        if name in ("sblo_patterns", "sblo_harness", "sblo_clones"):
            root = str(args.get("root") or ".")
            max_files = max(1, min(int(args.get("max_files") or 2000), 10000))
            if not os.path.isdir(root):
                raise ValueError("target root not found: %r (give an existing source tree)" % root)
            if name == "sblo_patterns":
                from .sblo import pickle_audit
                return pickle_audit.detect_patterns(root, max_files=max_files)
            if name == "sblo_clones":
                from .sblo import clones as sblo_clones_mod
                min_lines = max(3, min(int(args.get("min_lines") or 5), 100))
                return sblo_clones_mod.find_clones(root, min_lines=min_lines, max_files=max_files)
            from .sblo import pickle_audit
            h = pickle_audit.audit_harness(root, max_files=max_files)
            h["agent_defenses"] = pickle_audit.audit_agent_defenses(root, max_files=max_files)
            h["boundaries"] = pickle_audit.classify_boundaries(root, max_files=max_files)
            h["lifecycle"] = pickle_audit.audit_lifecycle(root, max_files=max_files)
            h["security_decisions"] = pickle_audit.security_decision_coverage(h)
            return h
        if name != "sblo_reparse_changed" and not os.path.isfile(dbp):
            raise ValueError("sblo database not found: %r (scan first: sblo scan --root ... --db ...)" % dbp)
        from .sblo import db as sblo_db, rules as sblo_rules, sblo_cli
        if name == "sblo_list_bom":
            db = sblo_db.Db(dbp)
            lim = max(1, min(int(args.get("limit") or 50), 500))
            rows = [dict(r) for r in db.conn.execute(
                "SELECT c.name, c.in_cycle, c.layer, c.reach_count, f.path FROM components c "
                "JOIN files f ON c.file_id=f.id ORDER BY c.in_cycle DESC, c.reach_count DESC LIMIT ?", (lim,))]
            return {"components": rows, "count": len(rows)}
        if name == "sblo_search_components":
            db = sblo_db.Db(dbp)
            q = "%" + str(args.get("q") or "") + "%"
            comps = [dict(r) for r in db.conn.execute(
                "SELECT name, in_cycle, layer FROM components WHERE name LIKE ? LIMIT 20", (q,))]
            ents = [dict(r) for r in db.conn.execute(
                "SELECT name, kind, longname FROM entities WHERE name LIKE ? LIMIT 20", (q,))]
            if args.get("kind"):
                ents = [e for e in ents if str(args.get("kind")) in e["kind"]]
            return {"components": comps, "entities": ents}
        if name == "sblo_find_dependencies":
            db = sblo_db.Db(dbp)
            comp = str(args.get("component") or "")
            direction = str(args.get("direction") or "depends")
            depth = max(1, min(int(args.get("depth") or 1), 5))
            levels: List[Dict[str, Any]] = [{"level": 0, "components": [comp]}]
            seen = {comp}
            frontier = [comp]
            for lvl in range(depth):
                nxt: List[str] = []
                for c in frontier:
                    for dep in (db.depends(c) if direction == "depends" else db.dependsby(c)):
                        if dep not in seen:
                            seen.add(dep)
                            nxt.append(dep)
                levels.append({"level": lvl + 1, "components": sorted(nxt)})
                frontier = nxt
            return {"component": comp, "direction": direction, "levels": levels}
        if name == "sblo_cycles_layers":
            db = sblo_db.Db(dbp)
            cycles = [dict(r) for r in db.conn.execute(
                "SELECT c.name, c.layer, c.reach_count FROM components c WHERE c.in_cycle=1 "
                "ORDER BY c.reach_count DESC")]
            layer_map: Dict[Any, List[str]] = {}
            for r in db.conn.execute(
                    "SELECT c.layer AS layer, c.name AS name FROM components c ORDER BY c.layer"):
                layer_map.setdefault(r["layer"], []).append(r["name"])
            return {"cycle_components": cycles, "cycle_count": len(cycles), "layers": layer_map}
        if name == "sblo_get_provenance":
            db = sblo_db.Db(dbp)
            comp = str(args.get("component") or "")
            row = db.conn.execute(
                "SELECT p.authors, p.commit_count, p.last_hash, p.last_iso_date, p.days_since_modified "
                "FROM provenance p JOIN files f ON p.file_id=f.id WHERE f.path=? OR f.path LIKE ?",
                (comp, "%" + comp)).fetchone()
            if row is None:
                raise ValueError("no provenance recorded for %r (outside a git repo, or not scanned)" % comp)
            return {"component": comp, **dict(row)}
        if name == "sblo_get_violations":
            db = sblo_db.Db(dbp)
            rules_dir = str(args.get("rules_dir") or "rules")
            rules = sblo_rules.load_rules_dir(rules_dir)
            tags = [t.strip() for t in str(args.get("tags") or "").split(",") if t.strip()] or None
            comps = [{"name": os.path.basename(r["path"]), "file": r["path"], "version": "unknown"}
                     for r in db.files()]
            violations = sblo_rules.run_rules(rules, {"components": comps}, comps, tags)
            return {"rules": len(rules), "violations": violations[:50], "total": len(violations)}
        if name == "sblo_export":
            class _A:
                db = dbp
                format = str(args.get("format") or "cdx")
                out = str(args.get("out"))
            sblo_cli.cmd_export(_A())
            return {"exported": _A.out, "format": _A.format}
        if name == "sblo_arch_qa":
            from .sblo import qa as sblo_qa
            db = sblo_db.Db(dbp)
            return sblo_qa.answer(db, str(args.get("question") or ""), str(args.get("ent") or "") or None)
        if name == "sblo_reparse_changed":
            from .sblo.db import scan as sblo_scan
            root = str(args.get("root") or "")
            target = str(args.get("db") or "")
            mod = sblo_cli._git_changed(root)
            summary = sblo_scan(root, target, with_provenance=False)
            return {"root": root, "changed_files": len(mod),
                    "scan": {k: v for k, v in summary.items() if k != "db"}}
        raise ValueError("unknown sblo tool %r" % name)

    raise ValueError("unknown tool %r" % name)


def _tools_list() -> List[Dict[str, Any]]:
    """Our tool defs plus, when BTS_SBOM_MCP_HOST_CONFIG names a config, the EXTERNAL servers' tools under the
    measured qualified names mcp__<server>__<tool> (RCL02). Unset, this is exactly TOOL_DEFS - byte-identical."""
    host = mcp_host_mod.configured_host()
    if host is None:
        return TOOL_DEFS
    ext = [{"name": t["name"],
            "description": "%s (external MCP server '%s')" % (t.get("description") or t["name"], t["server"]),
            "inputSchema": t.get("inputSchema") or {"type": "object", "properties": {}, "required": []}}
           for t in host.tools()]
    return TOOL_DEFS + ext


def _host_value(host: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    """One external tool call; a transport/error McpError becomes a clean tool-failure value, never a crash."""
    try:
        return host.call_tool(name, args)
    except mcp_host_mod.McpError as exc:
        raise ValueError("external tool failed: %s" % exc)


def handle(s: Session, msg: Any, notify: Optional[Callable[[Dict[str, Any]], None]] = None) -> Optional[Dict[str, Any]]:
    """One JSON-RPC message in, one response out (None for notifications). Never raises.

    ``notify``, when given, is called with a JSON-RPC notification object for every ``notifications/progress``
    message a long-running tool (``run_scan``) emits while the call is in flight - ``serve_stdio`` wires it to
    write+flush immediately so a client sees progress before the final response. ``None`` (the default, used by
    every direct ``handle()`` call in the test suite) means no mid-call notification is possible; a tool that
    would have emitted one simply skips it - the final result is unaffected."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "not a JSON-RPC 2.0 message"}}
    mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
    if not isinstance(params, dict):
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "params must be an object"}}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": PROTOCOL_VERSION,
                                                        "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                                                        "serverInfo": {"name": SERVER_NAME, "version": __version__}}}
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": _tools_list()}}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"resources": RESOURCES}}
    if method == "resources/read":
        uri = str(params.get("uri") or "")
        try:
            text = _resource_text(s, uri)
        except KeyError:
            return {"jsonrpc": "2.0", "id": mid,
                    "result": {"contents": [], "isError": True,
                               "content": [{"type": "text", "text": "unknown resource %r (known: %s)" % (uri, ", ".join(r["uri"] for r in RESOURCES))}]}}
        return {"jsonrpc": "2.0", "id": mid,
                "result": {"contents": [{"uri": uri, "mimeType": next((r["mimeType"] for r in RESOURCES if r["uri"] == uri), "text/plain"),
                                         "text": text}]}}
    if method == "prompts/list":
        cat = _prompt_catalog()
        return {"jsonrpc": "2.0", "id": mid,
                "result": {"prompts": [{"name": nm, "description": e["description"], "arguments": e["arguments"],
                                        "fingerprint": e["fingerprint"]} for nm, e in cat]}}
    if method == "prompts/get":
        pname = str(params.get("name") or "")
        cat = dict(_prompt_catalog())
        entry = cat.get(pname)
        if entry is None:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "unknown prompt %r (known: %s)" % (
                pname, ", ".join(sorted(cat)))}}
        pargs = params.get("arguments") or {}
        if not isinstance(pargs, dict):
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "arguments must be an object"}}
        for spec in entry["arguments"]:
            if spec.get("required") and not str(pargs.get(spec["name"]) or "").strip():
                return {"jsonrpc": "2.0", "id": mid,
                        "error": {"code": -32602, "message": "missing required argument %r for prompt %r" % (spec["name"], pname)}}
        text = _render_prompt(entry, pargs)
        return {"jsonrpc": "2.0", "id": mid,
                "result": {"description": entry["description"],
                          "messages": [{"role": "user", "content": {"type": "text", "text": text}}]}}
    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        host = mcp_host_mod.configured_host()
        external = host is not None and name.startswith("mcp__")
        if not external and name not in {t["name"] for t in TOOL_DEFS}:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "unknown tool %r" % name}}
        meta = params.get("_meta")
        token = meta.get("progressToken") if isinstance(meta, dict) else None
        _t0 = time.monotonic()
        outcome, value, err_head = "ok", None, ""
        try:
            if external:
                value = _host_value(host, name, args)      # RCL02 routing: qualified names go to the external server
            elif _MCP_TIMEOUT > 0:                           # C58: a bounded call - the work itself is not cancellable
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as _ex:
                    value = _ex.submit(_tool_result, s, name, args, notify, token).result(timeout=_MCP_TIMEOUT)
            else:
                value = _tool_result(s, name, args, notify, token)
        except concurrent.futures.TimeoutError:
            outcome, err_head = "timeout", "timed out after %ss" % _MCP_TIMEOUT
            return {"jsonrpc": "2.0", "id": mid,
                    "result": {"content": [{"type": "text", "text": "tool timed out after %ss - the underlying work is NOT cancelled "
                                                           "(stdlib threads cannot be killed) and may still finish; its result is not reflected here" % _MCP_TIMEOUT}],
                               "isError": True}}
        except (ValueError, KeyError) as exc:
            outcome, err_head = "failed", str(exc)[:200]
            return {"jsonrpc": "2.0", "id": mid,
                    "result": {"content": [{"type": "text", "text": "tool failed: %s" % err_head}], "isError": True}}
        except Exception as exc:                           # noqa: BLE001 - the tool reports, it never crashes the session
            outcome, err_head = "crashed", "%s: %s" % (type(exc).__name__, str(exc)[:180])
            return {"jsonrpc": "2.0", "id": mid,
                    "result": {"content": [{"type": "text", "text": "tool crashed: %s" % err_head},
                                           ], "isError": True}}
        finally:
            _audit(s, name, args, _t0, outcome, err_head)  # C58: every call audited, errors counted per tool
        return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(value, ensure_ascii=False)}],
                                                        "isError": False}}
    if method == "sampling/createMessage":                 # MCP sampling (course 6-1, D2 §20): the SERVER asks the CLIENT's
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601,   # model - but this server HOLDS its own gated client instead
                    "message": "this server does not consume client sampling: it runs its own gated LLM client "
                               "(promptreg + budget + retry ledger); its initialize declares no sampling capability."}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found: %s" % method}}


def serve_stdio(s: Session, reader: Any, writer: Any) -> int:
    """Line-delimited loop. ``reader``/``writer`` are injectable so tests drive the protocol without pipes."""
    def _notify(obj: Dict[str, Any]) -> None:
        writer.write(json.dumps(obj, ensure_ascii=False) + "\n")
        try:
            writer.flush()
        except AttributeError:
            pass

    for line in reader:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error: %s" % str(exc)[:120]}}
        else:
            resp = handle(s, msg, notify=_notify)
        if resp is not None:
            writer.write(json.dumps(resp, ensure_ascii=False) + "\n")
            try:
                writer.flush()
            except AttributeError:
                pass
    return 0
