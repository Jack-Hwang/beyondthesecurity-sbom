"""QA/security track=sbom: provenance correctness of ``lineage.commit`` for a local-folder source.

Status 2026-12-12: FIXED (QA-SBOM-05) - a clean source keeps its own real HEAD; this test is the regression guard.

``bts_sbom_app/workspace.py:prepare()`` is the source-acquisition step every scan/SBOM run goes
through for a LOCAL folder. The module's own docstring (workspace.py:7-8) states the intended
contract: "A local folder with uncommitted changes is analysed *with* those changes (the copy
carries them as a baseline commit) and the fact is recorded in ``lineage``" -- i.e. the baseline
commit exists to let a DIRTY work copy be diffed/analysed; a clean source should not need one.

The actual code (workspace.py:224-234) does not gate the commit on dirtiness:

    git(dest, "add", "-A")
    git(dest, "commit", "-q", "--allow-empty", "-m", "bts-sbom: baseline snapshot of work copy")
    lin = head(dest)
    lin.update(source=p, uncommitted_changes_included=dirty)

``git commit --allow-empty`` runs UNCONDITIONALLY, even when the source folder already had its own
clean git history (dirty is False). ``head(dest)`` then reads back the WORK COPY's new HEAD -- the
just-created throwaway "baseline snapshot" commit -- not the real commit the source repository was
at. That throwaway SHA is recorded as ``lineage["commit"]`` and, downstream, as the CycloneDX
``bts-sbom:lineage:commit`` metadata property and the SPDX/record lineage block.

Measured end to end (2026-12-11, scratch e2e fixture under
C:\\Users\\Public\\Documents\\ESTsoft\\CreatorTemp\\qa_1211\\e2e): the source repo `proj`'s real HEAD
was `e1121e35130200922330c08df4d587c4dc7ef957` ("init"), completely clean (`git status --short`
empty). The emitted SBOM's `bts-sbom:lineage:commit` property was
`1cc727cdc048c0462633a06cb122fa5d862e8de6` ("bts-sbom: baseline snapshot of work copy") -- a commit
that exists ONLY in the disposable work copy and is discarded with it, so it can never be found,
fetched or checked out from the real project. This defeats the purpose of a provenance/lineage
field (NTIA/CRA-style traceability back to the exact analysed revision): for every local-folder
scan of a project that already has git history, the recorded commit is NOT the project's real
commit, even when there was nothing to snapshot.

Honest scope note: produced in a timeboxed QA pass; this file does not attempt the full SBOM
FORMAT CORRECTNESS track (independent CycloneDX/SPDX schema validator) -- see the handback report.
"""
from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from bts_sbom_app import workspace  # noqa: E402


def test_a_clean_local_source_keeps_its_own_real_head_as_the_lineage_commit(make_repo):
    """For a local folder that is already a clean git repo (no uncommitted changes), the recorded
    lineage commit must be the SOURCE's own real HEAD -- verifiable by cloning/checking out the
    original project -- not a commit that only ever existed in the throwaway work copy."""
    src = make_repo({"requirements.txt": "flask==1.0\n"})
    real_head = workspace.git(src, "rev-parse", "HEAD")[1].strip()
    rc, status, _ = workspace.git(src, "status", "--porcelain")
    assert rc == 0 and status.strip() == "", "fixture must be clean for this probe"

    work_root = os.path.join(src, "..", "work")
    os.makedirs(work_root, exist_ok=True)
    res = workspace.prepare(src, work_root)

    assert res["ok"], res
    assert res["lineage"]["uncommitted_changes_included"] is False  # nothing was dirty
    assert res["lineage"]["commit"] == real_head, (
        "lineage.commit must be the source's real HEAD (%r) for a clean source, not a fabricated "
        "work-copy commit (%r)" % (real_head, res["lineage"]["commit"])
    )
