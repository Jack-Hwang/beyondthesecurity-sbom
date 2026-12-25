"""Command line: scan | patch | arch | batch | loop | evalrag | evalchat | contextpack | chat | books | serve."""
from __future__ import annotations

import argparse
import io
import json
import os
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional

from . import __version__, arch as archmod, batch, chat as chatmod, evals, loop, pipeline, rag, report, workspace
from . import cli_ext
from .llm import ChatClient
from .util import console_text, kv, read_json, write_json


def _client(root: str, no_llm: bool, cfg: Optional[str]) -> Optional[ChatClient]:
    if cfg:
        os.environ["BTS_SBOM_LLM_CONFIG"] = cfg
    if no_llm:
        return None
    c = ChatClient.from_env(ledger=os.path.join(root, "evidence", ".llm_ledger.json"))
    return c if c.available else None


def _settings(a: argparse.Namespace) -> Dict[str, Any]:
    s: Dict[str, Any] = {"offline": a.offline, "online_license": not a.no_license_online, "license_extra_registries": not a.no_license_extra, "use_llm": not a.no_llm, "lang": a.lang,
                         "arch_online": a.arch_online}
    s["engine_opts"] = {"dedupe": not a.no_dedupe, "merge_ruby_platforms": not a.no_ruby_merge, "go_mvs": not a.no_go_mvs,
                        "transitive": bool(getattr(a, "transitive", False))}
    if getattr(a, "industries", None):
        s["industries"] = [x.strip() for x in a.industries.split(",") if x.strip()]
    if getattr(a, "policy", None):
        s["policy"] = read_json(a.policy, {})
    if getattr(a, "patch", False) or a.cmd == "patch":
        s.update(patch=True, approved=bool(getattr(a, "approve", False)), approval_token=getattr(a, "token", None), rounds=a.rounds,
                 deliver_target=getattr(a, "deliver", "branch"), compat_mode=getattr(a, "compat", "block"),
                 compat_runtime=bool(getattr(a, "compat_runtime", False)))
        kw = {k: v for k, v in (("dest", getattr(a, "dest", None)), ("remote_url", getattr(a, "remote", None)),
                                ("allow_origin_write", getattr(a, "allow_origin_write", False)), ("allow_push", getattr(a, "allow_push", False)),
                                ("open_pr", getattr(a, "open_pr", False))) if v}
        s["deliver_kw"] = kw
    return s


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--out", default=None, help="evidence output folder (default: <repo>/evidence/runs)")
    p.add_argument("--work", default=None, help="work-copy folder (default: a temp folder)")
    p.add_argument("--offline", action="store_true")
    p.add_argument("--no-license-online", action="store_true")
    p.add_argument("--no-license-extra", action="store_true", help="disable the wider registry fallbacks (npm legacy licenses, Maven POM)")
    p.add_argument("--no-llm", action="store_true")
    p.add_argument("--no-dedupe", action="store_true", help="keep one finding per manifest instead of merging duplicates")
    p.add_argument("--no-ruby-merge", action="store_true", help="keep RubyGems platform variants as separate components")
    p.add_argument("--no-go-mvs", action="store_true", help="treat go.sum-only module versions as installed")
    p.add_argument("--llm-config", default=None)
    p.add_argument("--lang", default="ko", choices=("ko", "en"))
    p.add_argument("--arch-online", action="store_true", help="use endoflife.date for runtime EOL")
    p.add_argument("--industries", default=None)
    p.add_argument("--policy", default=None)
    p.add_argument("--json", action="store_true")
    p.add_argument("--transitive", action="store_true",
                   help="Maven pom.xml: also add the transitive dependencies (deps.dev graph, nearest-wins, online; an approximation of the class path). "
                        "Without it a pom.xml SBOM lists the declared dependencies only and the coverage line says so")


def _patch_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--approve", action="store_true", help="apply the patch (without it only the plan is shown)")
    p.add_argument("--token", default=None, help="approval digest of the reviewed plan")
    p.add_argument("--rounds", type=int, default=2)
    p.add_argument("--compat", default="block", choices=("off", "warn", "block"),
                   help="compatibility gate: measure the project's used API against each target release; block holds only BREAKING upgrades (default), warn reports, off skips")
    p.add_argument("--compat-runtime", action="store_true",
                   help="ALSO run the project's own test suite before/after in throw-away copies (executes project code; opt-in; reverts the patch on a regression)")
    p.add_argument("--deliver", default="branch", choices=("branch", "folder", "inplace", "github"))
    p.add_argument("--dest", default=None)
    p.add_argument("--allow-origin-write", action="store_true")
    p.add_argument("--remote", default=None)
    p.add_argument("--allow-push", action="store_true")
    p.add_argument("--open-pr", action="store_true")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="bts-sbom-app", description="BTS-SBOM license / vulnerability / architecture analysis")
    ap.add_argument("--version", action="version", version="bts_sbom_app " + __version__)
    ap.add_argument("--root", default=evals.repo_root())
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="analyse one source (git URL, owner/repo or folder)")
    s.add_argument("source"); s.add_argument("--name"); s.add_argument("--ref"); s.add_argument("--depth", type=int, default=200)
    _common(s)
    s.add_argument("--patch", action="store_true"); _patch_args(s)
    p = sub.add_parser("patch", help="plan or apply dependency fixes")
    p.add_argument("source"); p.add_argument("--name"); p.add_argument("--ref"); p.add_argument("--depth", type=int, default=200)
    _common(p); _patch_args(p)
    a = sub.add_parser("arch", help="legacy architecture analysis")
    a.add_argument("source"); a.add_argument("--ref"); a.add_argument("--depth", type=int, default=200)
    a.add_argument("--dgml", default=None, help="write the import graph as a Visual Studio Code Map (.dgml)")
    a.add_argument("--dgml-layers", default=None, help="write the layer validation map (.dgml): violations red, bypassed amber")
    a.add_argument("--validate-dgml", default=None, help="read an existing .dgml code map and validate it against --layers rules")
    a.add_argument("--layers", default=None, help="layer rules JSON: deny-by-default may_depend_on allow-lists (see arch_map.rules_example)")
    _common(a)
    b = sub.add_parser("batch", help="analyse many sources")
    b.add_argument("sources_json"); b.add_argument("--tag", default="batch"); b.add_argument("--jobs", type=int, default=1)
    b.add_argument("--retry-failed", default=None, metavar="RUN_DIR", help="re-analyse ONLY the sources that failed in a prior run directory and merge them into its set by source id")
    b.add_argument("--patch", action="store_true"); _common(b); _patch_args(b)
    l = sub.add_parser("loop", help="run one loop-engineering pass (golden batch + RAG eval + gate)")
    l.add_argument("sources_json"); l.add_argument("--variable", required=True); l.add_argument("--hypothesis", default="")
    l.add_argument("--tag", default="pass"); l.add_argument("--jobs", type=int, default=1); l.add_argument("--patch", action="store_true")
    _common(l); _patch_args(l)
    e = sub.add_parser("evalrag", help="retrieval + chatbot grounding evaluation")
    e.add_argument("--golden", default=None); e.add_argument("--json", action="store_true")
    e.add_argument("--calibrate", action="store_true", help="reliability table of the RAG confidence gate (top-hit BM25 score buckets vs accuracy / out-of-domain false accepts); exit 1 when the committed min_bm25 is not safe at the exact per-item check")
    ec = sub.add_parser("evalchat", help="tool-routing evaluation of the governance and action tools (BSA-AC-209): regex baseline, LLM planner with --llm-config")
    ec.add_argument("--llm-config", default=None); ec.add_argument("--json", action="store_true")
    cp = sub.add_parser("contextpack", help="bounded read-only view of a LOCAL source folder: license files + import sites of one package")
    cp.add_argument("folder"); cp.add_argument("--package", default=None); cp.add_argument("--max-chars", type=int, default=60000)
    cp.add_argument("--cxml", action="store_true", help="print the rendergit-style text for an LLM chat"); cp.add_argument("--json", action="store_true")
    el = sub.add_parser("evallicense", help="license identification gold set: deterministic baseline, and the council when configured")
    el.add_argument("--council-config", default=None); el.add_argument("--max-cases", type=int, default=None); el.add_argument("--json", action="store_true")
    co = sub.add_parser("council", help="license council over the unresolved license evidence of one analysed project (suggestions only)")
    co.add_argument("--evidence", required=True); co.add_argument("--project", required=True); co.add_argument("--council-config", default=None)
    co.add_argument("--max-items", type=int, default=8); co.add_argument("--json", action="store_true")
    lg = sub.add_parser("looplog", help="render evidence/loop history as Markdown")
    lg.add_argument("--out", default=None)
    rl = sub.add_parser("ragloop", help="retrieval-only loop pass over the golden/dev/test sets")
    rl.add_argument("--variable", required=True); rl.add_argument("--hypothesis", default=""); rl.add_argument("--tag", default="rag")
    rl.add_argument("--rebaseline", default=None, metavar="REASON",
                    help="start a new baseline after a deliberate eval-set change (refused when no eval set changed: a regression is never a reason)")
    rl.add_argument("--json", action="store_true")
    bk = sub.add_parser("books", help="build the book knowledge base from a local folder of PDF/EPUB books")
    bk.add_argument("src"); bk.add_argument("--out", default=None, help="output folder (default: <root>/evidence/books)")
    bk.add_argument("--json", action="store_true")
    mc = sub.add_parser("mcp", help="serve the Model Context Protocol over stdio (JSON-RPC 2.0: tools/list, tools/call)")
    mc.add_argument("--evidence", default=None)
    rj = sub.add_parser("reimpl", help="clean-room reimplementation workbench: interface spec -> NEW code -> tests -> publish (brief 6)")
    rj.add_argument("source"); rj.add_argument("--component", required=True, help="module file inside the source, e.g. pkg/legacy.py")
    rj.add_argument("--out", default=None, help="artifact folder (default: <root>/evidence/reimpl/<component>)")
    rj.add_argument("--llm", action="store_true", help="use the LLM lane for implementation bodies (else deterministic scaffold)")
    rj.add_argument("--llm-config", default=None)
    rj.add_argument("--publish-dest", default=None, help="copy the result to this folder when everything passes")
    rj.add_argument("--allow-inplace", action="store_true", help="allow publish_dest to equal the analysed source")
    rj.add_argument("--attempts", type=int, default=2, help="clean-room candidates to try (best-of-N by the legacy oracle)")
    rj.add_argument("--why", default="compliance-risky license (clean-room reimplementation)")
    rj.add_argument("--json", action="store_true")
    c = sub.add_parser("chat", help="ask a grounded question (with --actions: analyse, patch with an approval token, record VEX decisions)")
    c.add_argument("question", nargs="?", default=None); c.add_argument("--evidence", default=None); c.add_argument("--project", default=None)
    c.add_argument("--llm", action="store_true"); c.add_argument("--llm-config", default=None); c.add_argument("--json", action="store_true")
    cli_ext.add_chat_flags(c)
    sv = sub.add_parser("serve", help="JSON API + small web UI")
    sv.add_argument("--port", type=int, default=8800); sv.add_argument("--host", default="127.0.0.1"); sv.add_argument("--evidence", default=None)
    sv.add_argument("--llm-config", default=None)
    sv.add_argument("--chat-actions", action="store_true", help="let /api/chat analyse sources, apply approved patches and record VEX decisions (each behind its confirmation)")
    cli_ext.add_commands(sub)
    return ap


def _out(a: argparse.Namespace, default_sub: str) -> str:
    return a.out or os.path.join(a.root, "evidence", default_sub)


def _print(obj: Any, as_json: bool, text: str = "") -> None:
    if as_json:
        print(json.dumps(obj, ensure_ascii=True, indent=1, default=str))
    else:
        print(console_text(text))          # stream-aware: real characters when the console can show them


def project_records(evidence: str) -> Dict[str, Any]:
    """name -> (folder of the record, record). When a name occurs in several runs the last one visited wins."""
    found: Dict[str, Any] = {}
    if not evidence or not os.path.isdir(evidence):
        return found
    for dp, _, fns in os.walk(evidence):
        for fn in fns:
            if fn.endswith(".json") and not fn.endswith((".cdx.json", ".spdx.json", ".vex.json")) and os.path.basename(dp) == fn[:-5]:
                rec = read_json(os.path.join(dp, fn), None)
                if isinstance(rec, dict) and rec.get("schema") in pipeline.PROJECT_SCHEMAS_ACCEPTED and not rec.get("error"):
                    found[rec["name"]] = (dp, rec)
    return found


def load_projects(evidence: str) -> Dict[str, Dict[str, Any]]:
    return {name: rec for name, (_, rec) in project_records(evidence).items()}


def evidence_chunks(projs: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for nm, rec in projs.items():
        out.extend(rag.chunk_markdown(report.project_md(rec), "evidence/" + nm + ".md", meta={"kind": "evidence", "project": nm}))
    return out


def main(argv: Optional[List[str]] = None) -> int:
    for st in (sys.stdout, sys.stderr):
        try:                                   # never crash on an un-encodable character; BTS_SBOM_UNICODE=1 forces UTF-8 output
            if os.environ.get("BTS_SBOM_UNICODE") == "1":
                st.reconfigure(encoding="utf-8", errors="replace")
            else:
                st.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    a = build_parser().parse_args(argv)
    if a.cmd in cli_ext.COMMANDS:
        return cli_ext.run(a)
    if a.cmd in ("scan", "patch"):
        if getattr(a, "approve", False) and not getattr(a, "token", None):
            print("note: --approve without --token applies the plan as computed now; pass --token <digest of the reviewed plan> to pin it",
                  file=sys.stderr)
        client = _client(a.root, a.no_llm, a.llm_config)
        work = a.work or tempfile.mkdtemp(prefix="bts_sbom_work_")
        rec = pipeline.run_project(a.source, work_root=work, out_dir=_out(a, "runs"), name=a.name, ref=a.ref, depth=a.depth, client=client,
                                   cache_dir=os.path.join(a.root, "evidence", "cache"), **_settings(a))
        if rec.get("error"):
            _print(rec, a.json, "ERROR: %s" % rec["error"])
            return 2
        pa = rec["patch"]
        if a.cmd == "patch" and pa.get("status") == "not_approved":
            md = report.project_md(rec) + "\n\nplan digest (use --approve --token %s): not applied" % pa.get("digest")
        else:
            md = report.project_md(rec)
        _print({k: v for k, v in rec.items() if k not in ("components", "vulns", "_docs")}, a.json, md + "\n\nwork copy: %s\nevidence: %s" % (rec.get("path"), (rec.get("artifacts") or {}).get("record")))
        if pa.get("status") in ("digest_mismatch", "regression_reverted", "blocked", "error", "compat_held", "compat_runtime_reverted"):
            return 1                           # a rejected / reverted patch must be visible to automation
        return 0
    if a.cmd == "arch":
        work = a.work or tempfile.mkdtemp(prefix="bts_sbom_work_")
        ws = workspace.prepare(a.source, work, ref=a.ref, depth=a.depth)
        if not ws["ok"]:
            _print(ws, a.json, "ERROR: " + ws["error"])
            return 2
        res = archmod.analyze(ws["path"], online=a.arch_online)
        edges, _gi = archmod.import_graph(ws["path"], archmod.collect_files(ws["path"], 4000))
        from . import arch_map
        txt = ["Architecture of %s" % a.source, "files %s, LOC %s" % (res["stack"]["files"], res["stack"]["loc"]), "graph: %s" % kv({k: v for k, v in res["graph"].items() if k in ("import_edges", "cycle_count", "tangle_ratio", "max_depth")})]
        hotspots = [h["file"] for h in (res.get("hotspots") or [])[:8]]
        cycle_nodes = set()
        for scc in archmod.sccs({n for e in edges for n in e}, set(edges)):
            if len(scc) > 1:
                cycle_nodes.update(scc)
        cycle_edges = [(x, y) for x, y in edges if x in cycle_nodes and y in cycle_nodes]
        if a.dgml:
            xml = arch_map.to_dgml("Architecture of %s" % a.source, sorted({n for e in edges for n in e}), edges,
                                   hotspots=hotspots, cycle_edges=cycle_edges)
            os.makedirs(os.path.dirname(a.dgml) or ".", exist_ok=True)
            with io.open(a.dgml, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(xml)
            txt.append("dgml: %s (nodes %d, links %d, hotspots %d, cycle links %d) - opens in Visual Studio Code Maps" % (
                a.dgml, len(set(n for e in edges for n in e)), len([1 for x, y in edges if x != y]),
                len(hotspots), len(cycle_edges)))
        if a.layers:
            rules = json.load(io.open(a.layers, encoding="utf-8"))
            vr = arch_map.layer_validate(edges, rules)
            res["layer_validation"] = vr
            txt.append("layer validation: %s - illegal %d, bypassed %d, unknown-layer edges %d (checked %d)" % (
                vr["verdict"], len(vr["violations"]), len(vr["bypassed"]), vr["unknown_layer_edges"], vr["checked"]))
        if a.validate_dgml:
            cmap = arch_map.read_dgml(a.validate_dgml)
            rules = json.load(io.open(a.layers, encoding="utf-8")) if a.layers else {}
            vr = arch_map.layer_validate(cmap["edges"], rules)
            vr["map_source"] = a.validate_dgml
            vr["groups"] = cmap.get("groups", [])
            res["layer_validation"] = vr
            txt.append("dgml validation: %s - %d edges across %d nodes, groups %s" % (
                vr["verdict"], vr["checked"], len(cmap["nodes"]), ",".join(cmap["groups"]) or "-"))
        if a.dgml_layers:
            if not a.layers:
                print("ERROR: --dgml-layers needs --layers rules.json", file=sys.stderr)
                return 2
            rules = json.load(io.open(a.layers, encoding="utf-8"))
            lmap = arch_map.to_layer_dgml("Layer validation of %s" % a.source, sorted({n for e in edges for n in e}), edges, rules)
            os.makedirs(os.path.dirname(a.dgml_layers) or ".", exist_ok=True)
            with io.open(a.dgml_layers, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(lmap)
            txt.append("layer map: %s - violations styled red, bypassed amber (opens in any DGML viewer)" % a.dgml_layers)
        txt += ["hotspot %s score %s" % (h["file"], h["score"]) for h in res["hotspots"][:5]] + ["%s %s: %s" % (m["kind"], m["target"], m["why"]) for m in res["modernization"]]
        _print(res, a.json, "\n".join(txt))
        return 0
    if a.cmd in ("batch", "loop"):
        srcs = read_json(a.sources_json, [])
        client = _client(a.root, a.no_llm, a.llm_config)
        out = _out(a, "batch")
        st = _settings(a)
        st["cache_dir"] = os.path.join(a.root, "evidence", "cache")
        if a.cmd == "batch":
            if getattr(a, "retry_failed", None):
                res = batch.retry_failed(srcs, a.retry_failed, out, tag=a.tag, jobs=a.jobs, client=client, settings=st, work_root=a.work)
            else:
                res = batch.run_batch(srcs, out, tag=a.tag, jobs=a.jobs, client=client, settings=st, work_root=a.work)
            _print(res["summary"], a.json, report.batch_md(res["summary"], res["records"]))
            return 0
        rag_e = evals.rag_eval(a.root)
        chat_e = evals.chat_eval(a.root)
        entry = loop.run_pass(a.tag, srcs, out, os.path.join(a.root, "evidence", "loop"), variable=a.variable, hypothesis=a.hypothesis, settings=st,
                              client=client, rag_eval=rag_e, chat_eval=chat_e, jobs=a.jobs, hyp_client=client, work_root=a.work)
        _print(entry, a.json, "pass %s [%s] decision=%s gate=%s\nfailed=%s undecidable=%s\nnext=%s" % (entry["pass"], a.variable, entry["decision"], entry["gate"]["pass"], entry["gate"]["failed"], entry["gate"].get("undecidable", []), [h["variable"] for h in entry["next"]["items"]]))
        return 0 if entry["decision"] != "rollback" else 1
    if a.cmd == "books":
        from . import books as booksmod
        out = a.out or os.path.join(a.root, "evidence", "books")
        t0 = time.time()
        reg = booksmod.build(a.src, out)
        t = reg.get("totals") or {}
        took = round(time.time() - t0, 1)
        txt = ["books: %s -> %s (%ss)" % (a.src, out, took),
               "files %s: ok %s, skipped %s, duplicates %s | sections %s, chars %s | pdftotext: %s" % (
                   t.get("files"), t.get("ok"), t.get("skipped"), t.get("duplicates"), t.get("sections"), t.get("chars"),
                   reg.get("pdftotext") or "NOT FOUND (pdfs skipped)")]
        for b in reg.get("books", []):
            if b.get("status") != "ok":
                why = b.get("reason") or ("duplicate of %s" % b.get("duplicate_of") or "?") if (b.get("reason") or b.get("duplicate_of")) else b.get("status")
                txt.append("  %s: %s (%s)" % (b.get("file"), b.get("status"), why))
        _print(reg, a.json, "\n".join(txt))
        return 0
    if a.cmd == "mcp":
        from . import mcp_server
        # stdout carries ONLY protocol messages (a stray line corrupts the MCP session); the banner goes to stderr
        print("bts-sbom MCP server: protocol %s, tools: %s" % (mcp_server.PROTOCOL_VERSION,
                                                               ", ".join(t["name"] for t in mcp_server.TOOL_DEFS)), file=sys.stderr)
        return mcp_server.serve_stdio(mcp_server.Session(a.root, a.evidence), sys.stdin, sys.stdout)
    if a.cmd == "reimpl":
        from . import reimpl as reimpl_mod
        client = _client(a.root, not a.llm, a.llm_config) if a.llm else None
        out = a.out or os.path.join(a.root, "evidence", "reimpl", os.path.splitext(os.path.basename(a.component))[0])

        def on_progress(ev: Dict[str, Any]) -> None:
            fields = " ".join("%s=%s" % (k, str(v)[:60]) for k, v in ev.items() if k not in ("event", "ts"))
            print("  [%s] %s" % (ev["event"], fields), flush=True)

        res = reimpl_mod.reimpl(a.source, a.component, out, client=client if (client is not None and client.available) else None,
                                license_ok=True, why=a.why, publish_dest=a.publish_dest,
                                allow_inplace=a.allow_inplace, attempts=max(1, min(a.attempts, 6)),
                                progress=on_progress)
        _print(res, a.json, "reimpl %s: %s (%s)" % (a.component, res["verdict"], res.get("reason", "all stages passed")))
        return 0 if res["verdict"] == "ok" else 1
    if a.cmd == "evalrag" and a.calibrate:
        from . import calibrate
        results = calibrate.probe_corpus(a.root)
        table = calibrate.reliability_table(results)
        chk = calibrate.check_threshold(results=results, table=table)
        write_json(os.path.join(a.root, "evidence", "calibration", "rag_gate.json"), {"table": table, "check": chk})
        _print({"table": table, "check": chk}, a.json,
               "RAG gate calibration: %d probe question(s), %d bucket(s); committed min_bm25=%s\nbucket check: %s (enclosing bucket OOD false-accept %s) | exact per-item check: %s (OOD false-accept %s) | safe score range %s\n%s" % (
                   len(results), len(table), chk["min_bm25"], "safe" if chk["bucket_safe"] else "NOT safe", chk["bucket_false_accept_rate"],
                   "safe" if chk["exact_safe"] else "NOT safe", chk["exact_ood_false_accept_rate"], chk["safe_range"], chk["note"]))
        return 0 if chk["exact_safe"] else 1
    if a.cmd == "evalrag":
        r = evals.rag_eval(a.root, a.golden)
        c = evals.chat_eval(a.root)
        _print({"rag": r, "chat": c}, a.json, "RAG recall@5=%s mrr=%s ndcg@5=%s ood=%s | chat found=%s routing=%s citation=%s" % (r["recall_at_k"], r["mrr"], r["ndcg_at_k"], r["ood_rate"], c["found_rate"], c["tool_routing_rate"], c["citation_accuracy"]))
        return 0 if not r["misses"] and not c["misses"] else 1
    if a.cmd == "evalchat":
        from . import evals_chat
        client = _client(a.root, False, a.llm_config) if a.llm_config else None
        r = evals_chat.governance_routing_eval(a.root, client)
        miss = "".join(" | %s -> expected %s, got %s" % (m["q"], m["expected"], ",".join(m.get("tools") or [])) for m in r["misses"][:4])
        _print(r, a.json, "%s router: %d of %d paraphrased governance/action questions reached the expected tool%s" % (
            r["router"], r["cases"] - len(r["misses"]), r["cases"], miss))
        return 0                                                  # the numbers are a measurement, not a target: the regex baseline misses on purpose
    if a.cmd == "contextpack":
        from . import contextpack
        try:
            pack = contextpack.build(a.folder, a.package, max_chars=a.max_chars)
        except ValueError as exc:
            _print({"error": str(exc)}, a.json, str(exc))
            return 2
        _print(pack, a.json, contextpack.to_cxml(pack) if a.cxml else "contextpack %s: %d items, %d import sites listed of %d, %d excluded, %d over budget, %d chars" % (
            pack["root"], len(pack["items"]), pack["import_sites_listed"], pack["import_sites_found"], len(pack["excluded"]), len(pack["dropped_over_budget"]), pack["chars"]))
        return 0
    if a.cmd == "evallicense":
        from . import council
        members, chair, note = council.members_from_config(a.council_config, os.path.join(a.root, "evidence", "llm"))
        r = evals.license_eval(a.root, members if len(members) >= 2 else None, chair, limit=a.max_cases)
        b = r["baseline"]
        line = "baseline: correct=%s confident_wrong=%s missed=%s abstained_ok=%s" % (b["correct"], b["confident_wrong"], b["missed"], b["abstained_correctly"])
        if "council" in r:
            c = r["council"]
            line += "\ncouncil: correct=%s confident_wrong=%s missed=%s abstained_ok=%s statuses=%s calls=%s conflicts=%d" % (
                c["correct"], c["confident_wrong"], c["missed"], c["abstained_correctly"], c["statuses"], c["calls"], len(c["conflicts"]))
        else:
            line += "\ncouncil: not run (%s)" % (note or "fewer than 2 members")
        _print(r, a.json, line)
        return 0
    if a.cmd == "council":
        from . import council
        found = project_records(a.evidence).get(a.project)
        if not found:
            _print({"error": "unknown project"}, a.json, "unknown project %r in %s" % (a.project, a.evidence))
            return 2
        members, chair, note = council.members_from_config(a.council_config, os.path.join(a.root, "evidence", "llm"))
        res = council.run_record(found[1], members, chair, cache_dir=os.path.join(a.root, "evidence", "llm", "council_cache"), max_items=a.max_items)
        write_json(os.path.join(found[0], "council.json"), res)
        _print(res, a.json, "council %s: %s items, statuses %s, calls %s, skipped %d%s" % (
            a.project, len(res["items"]), res["summary"], res["calls"], len(res["skipped"]), (" | " + note) if note else ""))
        return 0
    if a.cmd == "looplog":
        from . import looplog
        md = looplog.render(os.path.join(a.root, "evidence", "loop"))
        if a.out:
            with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(md)
        _print({}, False, md)
        return 0
    if a.cmd == "ragloop":
        try:
            e = loop.run_rag_pass(a.tag, os.path.join(a.root, "evidence", "loop"), a.root, variable=a.variable, hypothesis=a.hypothesis, rebaseline=a.rebaseline)
        except ValueError as exc:
            _print({"error": str(exc)}, a.json, "ERROR: %s" % exc)
            return 2
        _print(e, a.json, "rag pass %s [%s] decision=%s failed=%s undecidable=%s\n%s" % (e["pass"], a.variable, e["decision"], e["gate"]["failed"], e["gate"].get("undecidable", []), json.dumps(e["metrics"], sort_keys=True)))
        return 0 if e["decision"] != "rollback" else 1
    if a.cmd == "chat":
        return cli_ext.chat_main(a)
    if a.cmd == "serve":
        from . import server
        # the action session can also be opened by the operator's environment (containers set envs, not CLI flags;
        # BTS_SBOM_CHAT_ACTIONS=1 enables - the value can never force it OFF over an explicit --chat-actions)
        acts = bool(getattr(a, "chat_actions", False)) or os.environ.get("BTS_SBOM_CHAT_ACTIONS") == "1"
        return server.serve(a.root, a.host, a.port, a.evidence or os.path.join(a.root, "evidence", "runs"), getattr(a, "llm_config", None),
                            chat_actions=acts)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
