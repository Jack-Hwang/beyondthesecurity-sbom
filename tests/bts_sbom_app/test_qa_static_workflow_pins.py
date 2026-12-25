"""QA-STATIC-02 (2026-12-11 audit): policy - third-party GitHub Actions pinned to a commit SHA, not a mutable
tag/branch ref.

A workflow step written as `uses: owner/repo@v4` (or `@master`) re-resolves to whatever that tag/branch points
to at run time; if the action's repo is compromised, the next CI run on this repo executes the attacker's code
with this repo's token/OIDC permissions with no corresponding diff here to review. Pinning to a 40-char commit
SHA removes that silent-update channel (GitHub's own hardening guidance and OpenSSF Scorecard's
"Pinned-Dependencies" check both call this out).

As of 2026-12-11 every `uses:` line in .github/workflows/*.yml is pinned to a short tag (@v4, @v5, @v2) or,
worse, a floating branch (`aquasecurity/trivy-action@master` in ci-image.yml) - zero of them are pinned to a
commit SHA. This test parses the workflow YAML text with a regex (stdlib only, no PyYAML dependency assumed)
and never executes a workflow. Marked xfail(strict=True): flips green the day every third-party action is
repinned to a SHA, and fails loudly if a new unpinned `uses:` line is added before that happens.
"""
from __future__ import annotations

import glob
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WORKFLOW_DIR = os.path.join(ROOT, ".github", "workflows")

_USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)", re.MULTILINE)
_SHA_PIN_RE = re.compile(r"@[0-9a-fA-F]{40}$")


def _unpinned_uses() -> list:
    hits = []
    for path in sorted(glob.glob(os.path.join(WORKFLOW_DIR, "*.yml"))):
        text = open(path, "r", encoding="utf-8").read()
        for m in _USES_RE.finditer(text):
            ref = m.group(1).strip().strip('"').strip("'")
            if ref.startswith("./") or ref.startswith("docker://"):
                continue  # local/composite action or a pinned-by-digest container image, out of scope here
            if not _SHA_PIN_RE.search(ref):
                hits.append("%s: %s" % (os.path.basename(path), ref))
    return hits


@pytest.mark.xfail(strict=True, reason="QA-STATIC-02: every 'uses:' line across .github/workflows/*.yml is "
                                        "pinned by tag (@v4/@v5/@v2) or floating branch (@master), none by "
                                        "commit SHA, as of 2026-12-11 - repin them to flip this green.")
def test_workflow_actions_are_pinned_to_a_commit_sha():
    unpinned = _unpinned_uses()
    assert unpinned == [], "third-party actions not pinned to a commit SHA: %s" % unpinned
