"""CLI verbs for exploit priority, CRA Article 14 drafts, watch, images, reachability, SBOM exchange, snippets, the
install gate and ticket filing.  The parsers are registered in cli_ext.py; this module only dispatches."""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
from typing import Any

from .util import console_text, read_json, write_json


def _emit(obj: Any, out: str = "") -> None:
    if out:
        write_json(out, obj)
        print(console_text("written: %s" % out))
    else:
        print(console_text(json.dumps(obj, ensure_ascii=False, indent=1, default=str)))


def run(a: argparse.Namespace, evidence: str, record: Any, store: Any) -> int:
    cmd = a.cmd
    if cmd == "image-inspect":
        from . import imagescan
        try:
            data = imagescan.inspect(a.path)
        except ValueError as exc:
            print(console_text("ERROR: %s" % exc), file=sys.stderr)
            return 2
        if a.out:
            write_json(os.path.join(a.out, "bom.cdx.json"), imagescan.full_sbom(data, os.path.basename(a.path.rstrip("/\\")) or "image"))
            write_json(os.path.join(a.out, "image.json"), data)
        print(console_text(imagescan.render_md(data)))
        return 0
    if cmd == "watch":
        from . import watch
        res = watch.watch_all(evidence, offline=a.offline, webhook_url=a.webhook_url or None, dry_run=not a.send)
        _emit(res, a.out)
        return 0
    if cmd == "install-gate":
        from . import install_gate
        return install_gate.run_cli(a.targets + (["--allow-unverified"] if a.allow_unverified else []))
    if cmd == "snippet-scan":
        from . import snippet
        refs = []
        for spec in a.reference:
            parts = spec.rsplit("::", 3)
            if len(parts) < 3:
                print("ERROR: --reference must be <folder>::<name>::<version>[::<license>]", file=sys.stderr)
                return 2
            refs.append(dict(zip(("root", "name", "version", "license"), parts)))
        res = snippet.scan_tree(snippet.build_index(refs) if refs else None, a.target)
        _emit(dataclasses.asdict(res), a.out)
        return 0 if res.status == "measured" else 1
    if cmd == "import-sbom":
        from . import pipeline, sbom_import
        try:
            with open(a.file, "rb") as fh:
                data = fh.read(sbom_import.MAX_BYTES + 1)
        except OSError as exc:
            print(console_text("ERROR: cannot read %s: %s" % (a.file, exc.strerror or exc)), file=sys.stderr)
            return 2
        rec = sbom_import.import_sbom(data, name=a.name or None, source=os.path.basename(a.file), supplied_by=a.supplied_by)
        if rec.get("error"):
            print(console_text("ERROR: %s" % rec["error"]), file=sys.stderr)
            return 2
        pipeline.persist(rec, evidence)
        print(console_text("imported %s: %d components, %d vulnerabilities carried by the document (no new matching was run)" %
                           (rec["name"], len(rec["components"]), len(rec["vulns"]))))
        return 0
    if cmd in ("sign", "verify-sign"):
        from . import sbom_sign
        if cmd == "verify-sign":
            doc = read_json(a.sig)
            if not isinstance(doc, dict):
                print(console_text("ERROR: cannot read a signature document from %s" % a.sig), file=sys.stderr)
                return 2
            res = sbom_sign.verify_sbom(a.file, doc)
            _emit(res)
            return 0 if res["ok"] else 1
        if not os.path.isfile(a.file):
            print(console_text("ERROR: %s is not a file" % a.file), file=sys.stderr)
            return 2
        try:
            if a.gen_key:
                if os.path.exists(a.key):
                    print("ERROR: the key file already exists; it is not overwritten", file=sys.stderr)
                    return 2
                private, public = sbom_sign.generate_keypair()
                sbom_sign.write_private_key(a.key, private)
                sbom_sign.write_public_key(a.key + ".pub", public)
            signature = sbom_sign.sign_sbom(a.file, sbom_sign.read_private_key(a.key))
        except (OSError, ValueError) as exc:
            print(console_text("ERROR: %s" % exc), file=sys.stderr)
            return 2
        _emit(signature, a.out or a.file + ".sig.json")
        return 0

    folder, rec = record(a.project, evidence)
    if rec is None:
        print("ERROR: %r is not a project in %s" % (a.project, evidence), file=sys.stderr)
        return 2
    if cmd == "exploit":
        from . import exploit
        summary = exploit.enrich_vulns(rec.get("vulns") or [], offline=a.offline)
        _emit({"project": rec.get("name"), "summary": summary, "top": exploit.top_priority(rec.get("vulns") or [], a.limit)}, a.out)
        return 0
    if cmd == "cra14":
        from . import cra14
        if a.aware_at:
            hit = [c for c in cra14.kev_candidates(rec) if c.get("id") == a.id] or ([{"id": a.id}] if a.id else [])
            if not hit:
                print("ERROR: --aware-at needs --id", file=sys.stderr)
                return 2
            _emit(cra14.declare_from_candidate(folder, hit[0], aware_at=a.aware_at, kind=a.kind))
        if a.id:
            _emit(cra14.drafts_for(folder, a.id, rec=rec), a.out)
        else:
            _emit({"kev_candidates": cra14.kev_candidates(rec), "overdue": cra14.overdue(folder)}, a.out)
        return 0
    if cmd == "reach":
        from . import reach
        data = reach.analyze_record(rec, source_path=a.source or None)
        print(console_text(reach.render_md(data)))
        if a.out:
            write_json(a.out, data)
        return 0
    if cmd == "csaf":
        from . import csaf
        _emit(csaf.build_document(rec["name"], rec.get("vulns") or [], triage=store()), a.out)
        return 0
    if cmd == "spdx3":
        from . import spdx3
        _emit(spdx3.document(rec), a.out)
        return 0
    if cmd == "issues-file":
        from . import issues
        rows = [issues.Finding(package=str(v.get("package") or v.get("name") or ""), ecosystem=str(v.get("ecosystem") or ""),
                               version=str(v.get("version") or ""), advisory_id=str(v.get("id") or ""),
                               severity=str(v.get("severity") or "UNKNOWN"), summary=str(v.get("summary") or "")[:300],
                               project=str(rec.get("name") or "")) for v in (rec.get("vulns") or [])]
        done = issues.file_findings(rows, a.tracker, evidence_dir=evidence, dry_run=not a.apply)
        _emit([getattr(t, "__dict__", t) for t in done], a.out)
        return 0
    raise AssertionError(cmd)
