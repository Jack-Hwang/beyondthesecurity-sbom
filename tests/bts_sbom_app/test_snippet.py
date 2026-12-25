"""Tests for bts_sbom_app/snippet.py — winnowing-fingerprint snippet detection. Fully offline (no network,
no subprocess): everything here is local file I/O against tmp_path."""
from __future__ import annotations

import os

from bts_sbom_app import snippet


def _write(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path) or root, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def test_no_reference_index_is_unmeasured_not_no_copies(tmp_path):
    """AC: BSA-AC-1390

    An absent/empty reference index must report status='unmeasured' (never silently report a clean 'no
    copies found') — the central honesty-contract requirement for this module.
    """
    target = tmp_path / "target"
    target.mkdir()
    _write(str(target), "a.py", "print('hello')\n")

    r_none = snippet.scan_tree(None, str(target))
    assert r_none.status == "unmeasured" and r_none.matches == [] and "unmeasured" in r_none.reason

    empty_index = snippet.build_index([])
    assert empty_index.is_empty()
    r_empty = snippet.scan_tree(empty_index, str(target))
    assert r_empty.status == "unmeasured" and r_empty.matches == []

    # a source that points at a nonexistent folder also builds to an empty (unmeasured) index
    ghost_index = snippet.build_index([{"root": str(tmp_path / "does_not_exist"), "name": "x", "version": "1", "license": "MIT"}])
    assert ghost_index.is_empty()
    assert snippet.scan_tree(ghost_index, str(target)).status == "unmeasured"


def test_exact_copy_is_found_with_file_line_range_and_full_similarity(tmp_path):
    """AC: BSA-AC-1390

    With a real reference index, an exact verbatim copy is reported as a measured match carrying the
    target file name, a 1-based line range, the reference's name/version/license, and similarity 1.0.
    """
    ref = tmp_path / "reference"
    tgt = tmp_path / "target"
    ref.mkdir()
    tgt.mkdir()
    _write(str(ref), "sortlib.py", snippet._FIXTURE_REFERENCE)
    _write(str(tgt), "copy.py", snippet._FIXTURE_EXACT_COPY)
    _write(str(tgt), "unrelated.py", snippet._FIXTURE_UNRELATED)

    index = snippet.build_index([{"root": str(ref), "name": "sortlib", "version": "1.0", "license": "MIT"}])
    assert not index.is_empty() and index.files_indexed == 1

    result = snippet.scan_tree(index, str(tgt))
    assert result.status == "measured" and result.files_scanned == 2

    copy_matches = [m for m in result.matches if m.target_file == "copy.py"]
    assert len(copy_matches) == 1
    m = copy_matches[0]
    assert m.ref_name == "sortlib" and m.ref_version == "1.0" and m.ref_license == "MIT"
    assert m.start_line >= 1 and m.end_line >= m.start_line
    assert m.similarity == 1.0 and m.matched_fingerprints == m.total_fingerprints > 0

    # the unrelated file must never match (no shared fingerprints with the reference)
    assert not any(mm.target_file == "unrelated.py" for mm in result.matches)


def test_a_similarity_threshold_filters_weak_matches(tmp_path):
    """AC: BSA-AC-1390

    min_similarity is honored: raising it past a weak match's own similarity drops that match from the
    report, exercising the threshold parameter end to end.
    """
    ref = tmp_path / "reference"
    tgt = tmp_path / "target"
    ref.mkdir()
    tgt.mkdir()
    _write(str(ref), "sortlib.py", snippet._FIXTURE_REFERENCE)
    _write(str(tgt), "heavy.py", snippet._FIXTURE_HEAVY_RENAME)

    index = snippet.build_index([{"root": str(ref), "name": "sortlib", "version": "1.0", "license": "MIT"}])
    loose = snippet.scan_tree(index, str(tgt), min_similarity=0.0)
    strict = snippet.scan_tree(index, str(tgt), min_similarity=0.95)
    assert len(loose.matches) >= 1
    assert all(m.similarity < 0.95 for m in loose.matches)
    assert strict.matches == []


def test_precision_recall_measured_on_the_synthetic_fixture_and_not_perfect(tmp_path):
    """AC: BSA-AC-1392

    evaluate_fixture() measures precision/recall/F1 against a KNOWN ground truth on a small synthetic
    fixture and states the result (not a real-corpus benchmark). The fixture is deliberately not all-green:
    the heavily-renamed copy is a genuine, named miss at the default threshold, so recall must be < 1.0 while
    precision stays 1.0 (no false positives).
    """
    report = snippet.evaluate_fixture()
    assert report["status"] == "measured"
    metrics = report["metrics"]
    assert metrics["precision"] == 1.0
    assert 0.0 < metrics["recall"] < 1.0
    assert metrics["fn"] == 1 and metrics["fp"] == 0 and metrics["tp"] == 2
    assert "not a real-corpus benchmark" in report["note"]


def test_precision_recall_helper_scores_overlap_against_ground_truth():
    """AC: BSA-AC-1391

    precision_recall() counts a match as a true positive only when it overlaps a ground-truth range in the
    SAME file; a match in an unlisted file is a false positive, and a ground-truth range with no overlapping
    match is a false negative.
    """
    matches = [
        snippet.MatchRange("a.py", 10, 20, "ref@1", "ref", "1", "MIT", "ref.py", 1, 1.0, 5, 5),
        snippet.MatchRange("b.py", 1, 5, "ref@1", "ref", "1", "MIT", "ref.py", 1, 0.5, 2, 4),
    ]
    ground_truth = [("a.py", 15, 25), ("c.py", 1, 10)]
    metrics = snippet.precision_recall(matches, ground_truth)
    assert metrics["tp"] == 1    # a.py overlaps
    assert metrics["fp"] == 1    # b.py matched nothing in ground truth
    assert metrics["fn"] == 1    # c.py was never matched
    assert metrics["precision"] == 0.5
    assert metrics["recall"] == 0.5


def test_winnow_is_deterministic_and_empty_for_short_text():
    """AC: BSA-AC-1390

    Fingerprinting is pure and deterministic (same text -> same hashes every call, not salted like the
    builtin hash()), and text shorter than one k-gram yields an honestly empty fingerprint set.
    """
    text = "the quick brown fox jumps over the lazy dog " * 3
    a = snippet.winnow(text, k=15, window=10)
    b = snippet.winnow(text, k=15, window=10)
    assert a == b and len(a) > 0
    assert snippet.winnow("short", k=15, window=10) == []
