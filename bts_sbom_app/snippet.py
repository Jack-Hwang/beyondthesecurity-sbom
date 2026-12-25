"""bts_sbom_app/snippet.py — copied-code (snippet) detection by winnowing fingerprints.

Commercial SCA tools (Black Duck "Snippet Matching", FOSSA, Scanoss) report when a file CONTAINS a copy of a
known open-source snippet, not just "this whole file/package is a known component". This module gives BTS-SBOM
the same shape of answer, built only from stdlib (``hashlib``), with the honesty discipline the rest of this
app already follows:

* a match is reported only against a reference index the CALLER builds from local source folders they name
  (ecosystem metadata — name/version/license — travels with each folder; nothing is downloaded here);
* **no reference index configured is reported as ``status="unmeasured"``, never as "no copies found"** — the
  two are different claims and this module never lets one stand in for the other;
* the algorithm is the textbook "winnowing" scheme (Schleimer/Wilkerson/Aiken 2003, the same core MOSS/JPlag
  and Scanoss use): rolling k-gram hashes, a sliding window, the minimum hash of each window kept as a
  fingerprint (ties broken toward the rightmost occurrence, which is what keeps a long run of one repeated
  k-gram from emitting a fingerprint per position);
* similarity is reported per matched line range as "share of this range's own fingerprints that are also in
  the reference" — a measured fraction, not a single opaque score;
* :func:`evaluate_fixture` runs the whole pipeline over a small synthetic fixture built in a temp directory
  and reports precision/recall/F1 against a KNOWN ground truth, so the method's accuracy is measured and
  stated rather than asserted (fixture of a few files, not a claim about real-world corpora).

Hashing uses ``hashlib.blake2b`` (stdlib, fast, not `hash()` which is per-process salted and would make the
index non-reproducible across runs/processes).
"""
from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

DEFAULT_K = 15            # k-gram length, in normalized characters
DEFAULT_WINDOW = 10        # winnowing window length, in k-grams
DEFAULT_MIN_SIMILARITY = 0.30
DEFAULT_EXTENSIONS = (".py", ".c", ".h", ".cc", ".cpp", ".hpp", ".java", ".js", ".ts", ".go", ".rs", ".rb")
_WS_RUN = re.compile(r"\s+")


# --------------------------------------------------------------------------------------- normalization

def normalize_line(line: str) -> str:
    """Lower-cased, whitespace-collapsed line text. Deliberately simple (no comment-stripping, no tokenizing a
    specific language) — a false negative from this (a copy hidden behind heavy reformatting) is a named
    limitation, not a silent one; see the module docstring."""
    return _WS_RUN.sub(" ", line.strip()).lower()


class _Normalized:
    """A file's text as ONE normalized stream (lines joined by a single space, blank lines dropped) plus a
    map from character offset in that stream back to the original 1-based line number."""

    __slots__ = ("text", "_offsets")

    def __init__(self, raw: str):
        parts: List[str] = []
        offsets: List[Tuple[int, int]] = []        # (start_offset_in_text, line_no)
        pos = 0
        for lineno, raw_line in enumerate(raw.splitlines(), start=1):
            norm = normalize_line(raw_line)
            if not norm:
                continue
            if parts:
                parts.append(" ")
                pos += 1
            offsets.append((pos, lineno))
            parts.append(norm)
            pos += len(norm)
        self.text = "".join(parts)
        self._offsets = offsets

    def line_at(self, char_offset: int) -> int:
        """The original line number containing ``char_offset`` of :attr:`text` (binary search over segment starts)."""
        if not self._offsets:
            return 0
        lo, hi = 0, len(self._offsets) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self._offsets[mid][0] <= char_offset:
                lo = mid
            else:
                hi = mid - 1
        return self._offsets[lo][1]


def _kgram_hash(kgram: str) -> int:
    """A deterministic 64-bit hash of one k-gram (blake2b, truncated) — stable across processes/runs, unlike
    the builtin (PYTHONHASHSEED-salted) ``hash()``."""
    digest = hashlib.blake2b(kgram.encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, "big")


@dataclass(frozen=True)
class Fingerprint:
    """One winnowing-selected fingerprint: its hash and the character offset of the k-gram it was computed from."""
    hash: int
    offset: int


def winnow(text: str, *, k: int = DEFAULT_K, window: int = DEFAULT_WINDOW) -> List[Fingerprint]:
    """The winnowing fingerprint set of ``text`` (Schleimer/Wilkerson/Aiken, section 3): hash every k-gram,
    then keep the minimum-hash k-gram of every window of ``window`` consecutive k-grams (rightmost on a tie),
    deduplicating adjacent windows that keep the same one. Too-short input (fewer than ``k`` characters) has
    no k-grams at all and yields an empty, honestly-empty list — not an error."""
    n = len(text)
    if n < k:
        return []
    hashes = [(_kgram_hash(text[i:i + k]), i) for i in range(0, n - k + 1)]
    if len(hashes) <= window:
        # fewer k-grams than one window: winnowing still applies to the single window we have.
        best = min(hashes, key=lambda hp: (hp[0], -hp[1]))
        return [Fingerprint(best[0], best[1])]
    out: List[Fingerprint] = []
    last_selected: Optional[Tuple[int, int]] = None
    for start in range(0, len(hashes) - window + 1):
        w = hashes[start:start + window]
        best = min(w, key=lambda hp: (hp[0], -hp[1]))   # min hash; ties -> rightmost position
        if best != last_selected:
            out.append(Fingerprint(best[0], best[1]))
            last_selected = best
    return out


# --------------------------------------------------------------------------------------- reference index

@dataclass(frozen=True)
class ReferenceSource:
    ref_id: str
    name: str
    version: str
    license: str
    root: str


@dataclass(frozen=True)
class _RefEntry:
    ref_id: str
    rel_path: str
    line: int


class Index:
    """A winnowing fingerprint index built from the caller's own reference source folders. Empty until
    :meth:`add_source` + :meth:`build` are called; :meth:`is_empty` is what :func:`scan_tree` uses to decide
    between a real (measured) scan and an honestly-``unmeasured`` one."""

    def __init__(self, k: int = DEFAULT_K, window: int = DEFAULT_WINDOW, extensions: Sequence[str] = DEFAULT_EXTENSIONS):
        self.k = k
        self.window = window
        self.extensions = tuple(e.lower() for e in extensions)
        self.sources: Dict[str, ReferenceSource] = {}
        self._table: Dict[int, List[_RefEntry]] = {}
        self._fp_count: Dict[str, int] = {}          # ref_id -> total fingerprints indexed (for recall-style reporting)
        self.files_indexed = 0

    def is_empty(self) -> bool:
        return not self._table

    def add_source(self, root: str, *, name: str, version: str, license: str = "unverified", ref_id: str = "") -> ReferenceSource:
        rid = ref_id or ("%s@%s" % (name, version))
        src = ReferenceSource(rid, name, version, license, root)
        self.sources[rid] = src
        return src

    def build(self) -> "Index":
        for rid, src in self.sources.items():
            if not os.path.isdir(src.root):
                continue
            for dirpath, dirnames, filenames in os.walk(src.root):
                dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__")]
                for fn in filenames:
                    if os.path.splitext(fn)[1].lower() not in self.extensions:
                        continue
                    full = os.path.join(dirpath, fn)
                    rel = os.path.relpath(full, src.root).replace(os.sep, "/")
                    try:
                        with open(full, "r", encoding="utf-8", errors="replace") as fh:
                            raw = fh.read()
                    except OSError:
                        continue
                    norm = _Normalized(raw)
                    fps = winnow(norm.text, k=self.k, window=self.window)
                    self._fp_count[rid] = self._fp_count.get(rid, 0) + len(fps)
                    for fp in fps:
                        self._table.setdefault(fp.hash, []).append(_RefEntry(rid, rel, norm.line_at(fp.offset)))
                    self.files_indexed += 1
        return self


def build_index(sources: Sequence[Dict[str, str]], *, k: int = DEFAULT_K, window: int = DEFAULT_WINDOW) -> Index:
    """Build an :class:`Index` from a list of ``{"root", "name", "version", "license"}`` dicts (``license``
    defaults to ``"unverified"`` — never guessed). Returns an index with zero sources/fingerprints when
    ``sources`` is empty; callers check :meth:`Index.is_empty` before treating a scan as measured."""
    idx = Index(k=k, window=window)
    for s in sources:
        idx.add_source(s["root"], name=s.get("name", os.path.basename(str(s["root"]).rstrip("/\\")) or "unknown"),
                        version=s.get("version", "unknown"), license=s.get("license", "unverified"),
                        ref_id=s.get("ref_id", ""))
    idx.build()
    return idx


# --------------------------------------------------------------------------------------- matching

@dataclass(frozen=True)
class MatchRange:
    target_file: str
    start_line: int
    end_line: int
    ref_id: str
    ref_name: str
    ref_version: str
    ref_license: str
    ref_file: str
    ref_line: int
    similarity: float          # matched fingerprints in this range / total fingerprints in this range
    matched_fingerprints: int
    total_fingerprints: int


@dataclass(frozen=True)
class ScanResult:
    status: str                 # "measured" | "unmeasured"
    reason: str
    target_root: str
    files_scanned: int
    matches: List[MatchRange] = field(default_factory=list)


def _group_hits(hits: List[Tuple[int, int, _RefEntry]], gap: int = 6) -> List[List[Tuple[int, int, _RefEntry]]]:
    """Group hits (sorted by target line) into runs where consecutive hits are at most ``gap`` lines apart AND
    name the same reference id + file (a copy from a different reference file starts a new range)."""
    groups: List[List[Tuple[int, int, _RefEntry]]] = []
    # by reference file first: hits of other files on the same lines must not cut one copied block into pieces
    for h in sorted(hits, key=lambda t: (t[2].ref_id, t[2].rel_path, t[0])):
        line = h[0]
        ref = h[2]
        if groups:
            last = groups[-1]
            last_line, _, last_ref = last[-1]
            if line - last_line <= gap and ref.ref_id == last_ref.ref_id and ref.rel_path == last_ref.rel_path:
                last.append(h)
                continue
        groups.append([h])
    return groups


MIN_MATCH_LINES = 5
MIN_MATCH_FINGERPRINTS = 5


def scan_file(index: Index, path: str, rel_name: str) -> List[MatchRange]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
    except OSError:
        return []
    norm = _Normalized(raw)
    fps = winnow(norm.text, k=index.k, window=index.window)
    if not fps:
        return []
    hits: List[Tuple[int, int, _RefEntry]] = []
    hit_fp_offsets: set = set()
    for fp in fps:
        entries = index._table.get(fp.hash)
        if not entries:
            continue
        line = norm.line_at(fp.offset)
        for e in entries:
            hits.append((line, fp.offset, e))
            hit_fp_offsets.add(fp.offset)
    if not hits:
        return []
    out: List[MatchRange] = []
    for group in _group_hits(hits):
        start_line = min(g[0] for g in group)
        end_line = max(g[0] for g in group)
        ref = group[0][2]
        matched_offsets = {g[1] for g in group}
        # total fingerprints of THIS target file whose offset maps into [start_line, end_line]
        total_in_range = sum(1 for fp in fps if start_line <= norm.line_at(fp.offset) <= end_line)
        matched_in_range = sum(1 for off in matched_offsets if start_line <= norm.line_at(off) <= end_line)
        similarity = (matched_in_range / total_in_range) if total_in_range else 0.0
        # one shared line or a few k-grams is what any two programs share: not evidence of copying
        if end_line - start_line + 1 < MIN_MATCH_LINES or matched_in_range < MIN_MATCH_FINGERPRINTS:
            continue
        src = index.sources.get(ref.ref_id)
        out.append(MatchRange(
            target_file=rel_name, start_line=start_line, end_line=end_line,
            ref_id=ref.ref_id, ref_name=src.name if src else ref.ref_id, ref_version=src.version if src else "",
            ref_license=src.license if src else "unverified", ref_file=ref.rel_path, ref_line=ref.line,
            similarity=similarity, matched_fingerprints=matched_in_range, total_fingerprints=total_in_range))
    return out


def scan_tree(index: Optional[Index], target_root: str, *, min_similarity: float = DEFAULT_MIN_SIMILARITY,
              extensions: Sequence[str] = DEFAULT_EXTENSIONS) -> ScanResult:
    """Scan every source file under ``target_root`` against ``index``.

    ``index is None`` or :meth:`Index.is_empty` -> ``status="unmeasured"`` with zero matches and a stated
    reason — this is the honesty-contract requirement: an unconfigured reference index is a GAP, never a
    (false) "no copies found" result.
    """
    if index is None or index.is_empty():
        return ScanResult("unmeasured", "no reference index configured (0 sources indexed) — snippet copies are unmeasured, not absent", target_root, 0)
    if not os.path.isdir(target_root):
        return ScanResult("unmeasured", "the target is not a folder (missing, mistyped or a single file) - nothing was scanned", target_root, 0)
    exts = tuple(e.lower() for e in extensions)
    matches: List[MatchRange] = []
    files_scanned = 0
    for dirpath, dirnames, filenames in os.walk(target_root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__")]
        for fn in filenames:
            if os.path.splitext(fn)[1].lower() not in exts:
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, target_root).replace(os.sep, "/")
            files_scanned += 1
            for m in scan_file(index, full, rel):
                if m.similarity >= min_similarity:
                    matches.append(m)
    if not files_scanned:
        return ScanResult("unmeasured", "no source file with a scanned extension under the target - nothing was compared", target_root, 0)
    return ScanResult("measured", "", target_root, files_scanned, matches)


# --------------------------------------------------------------------------------------- precision/recall on a synthetic fixture

def _interval_overlaps(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start <= b_end and b_start <= a_end


def precision_recall(matches: Sequence[MatchRange], ground_truth: Sequence[Tuple[str, int, int]]) -> Dict[str, float]:
    """Measure matches found against a KNOWN ``ground_truth`` list of ``(target_file, start_line, end_line)``
    copied ranges: a match is a true positive when it overlaps a ground-truth range in the SAME file; a
    ground-truth range with no overlapping match is a false negative; a match with no overlapping ground-truth
    range is a false positive. Interval-overlap, not exact-line-match, is the generosity this method can
    honestly claim (winnowing reports the matched window, not necessarily the exact copied boundary)."""
    tp = 0
    matched_truth: set = set()
    fp = 0
    for m in matches:
        hit = False
        for i, (f, s, e) in enumerate(ground_truth):
            if f == m.target_file and _interval_overlaps(m.start_line, m.end_line, s, e):
                hit = True
                matched_truth.add(i)
        if hit:
            tp += 1
        else:
            fp += 1
    fn = len(ground_truth) - len(matched_truth)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {"precision": precision, "recall": recall, "f1": f1, "tp": tp, "fp": fp, "fn": fn}


_FIXTURE_REFERENCE = """\
def licensed_sort(items):
    # MIT-licensed reference implementation, used verbatim by one fixture target below
    result = list(items)
    for i in range(1, len(result)):
        key = result[i]
        j = i - 1
        while j >= 0 and result[j] > key:
            result[j + 1] = result[j]
            j -= 1
        result[j + 1] = key
    return result


def unrelated_helper(x, y):
    return x * 2 + y * 3
"""

_FIXTURE_EXACT_COPY = """\
import os


def licensed_sort(items):
    # MIT-licensed reference implementation, used verbatim by one fixture target below
    result = list(items)
    for i in range(1, len(result)):
        key = result[i]
        j = i - 1
        while j >= 0 and result[j] > key:
            result[j + 1] = result[j]
            j -= 1
        result[j + 1] = key
    return result


print(os.getpid())
"""

_FIXTURE_UNRELATED = """\
def completely_different_logic(a, b, c):
    total = 0
    for value in (a, b, c):
        total += value * value
    return total / 3
"""

#: one identifier renamed throughout (a common, light edit) — still detected well above the default threshold
_FIXTURE_LIGHT_RENAME = """\
def licensed_sort(values):
    # MIT-licensed reference implementation, used verbatim by one fixture target below
    result = list(values)
    for i in range(1, len(result)):
        key = result[i]
        j = i - 1
        while j >= 0 and result[j] > key:
            result[j + 1] = result[j]
            j -= 1
        result[j + 1] = key
    return result
"""

#: TWO identifiers renamed throughout and the comment dropped — a real, honestly-stated miss at the default
#: threshold (winnowing degrades with the fraction of unchanged text; this fixture target demonstrates that
#: limitation rather than hiding it behind an all-green fixture).
_FIXTURE_HEAVY_RENAME = """\
def licensed_sort(values):
    sorted_list = list(values)
    for i in range(1, len(sorted_list)):
        key = sorted_list[i]
        j = i - 1
        while j >= 0 and sorted_list[j] > key:
            sorted_list[j + 1] = sorted_list[j]
            j -= 1
        sorted_list[j + 1] = key
    return sorted_list
"""


def evaluate_fixture(*, k: int = DEFAULT_K, window: int = DEFAULT_WINDOW, min_similarity: float = DEFAULT_MIN_SIMILARITY) -> Dict[str, Any]:
    """Build a small synthetic fixture (one reference file; an exact copy, a lightly-renamed copy, a
    heavily-renamed copy and an unrelated file as targets), run :func:`build_index` + :func:`scan_tree` over
    it, and report measured precision/recall/F1 against the KNOWN ground truth (3 real copies, 1 true
    negative). This measures the METHOD on a toy fixture — not a claim about a real-world corpus — and is
    deliberately NOT all-green: the heavily-renamed copy is a genuine, stated miss at the default similarity
    threshold, because winnowing's accuracy degrades as more of the text changes."""
    import tempfile
    with tempfile.TemporaryDirectory(prefix="bts_sbom_snippet_fixture_") as tmp:
        ref_root = os.path.join(tmp, "reference")
        tgt_root = os.path.join(tmp, "target")
        os.makedirs(ref_root, exist_ok=True)
        os.makedirs(tgt_root, exist_ok=True)
        with open(os.path.join(ref_root, "sortlib.py"), "w", encoding="utf-8") as fh:
            fh.write(_FIXTURE_REFERENCE)
        with open(os.path.join(tgt_root, "exact_copy.py"), "w", encoding="utf-8") as fh:
            fh.write(_FIXTURE_EXACT_COPY)
        with open(os.path.join(tgt_root, "light_rename.py"), "w", encoding="utf-8") as fh:
            fh.write(_FIXTURE_LIGHT_RENAME)
        with open(os.path.join(tgt_root, "heavy_rename.py"), "w", encoding="utf-8") as fh:
            fh.write(_FIXTURE_HEAVY_RENAME)
        with open(os.path.join(tgt_root, "unrelated.py"), "w", encoding="utf-8") as fh:
            fh.write(_FIXTURE_UNRELATED)
        index = build_index([{"root": ref_root, "name": "sortlib", "version": "1.0", "license": "MIT"}], k=k, window=window)
        result = scan_tree(index, tgt_root, min_similarity=min_similarity, extensions=(".py",))
        # ground truth: 3 real copies (exact / light-rename / heavy-rename); unrelated.py is the true negative
        ground_truth = [("exact_copy.py", 4, 13), ("light_rename.py", 1, 10), ("heavy_rename.py", 1, 10)]
        metrics = precision_recall(result.matches, ground_truth)
        return {"status": result.status, "files_scanned": result.files_scanned, "matches": len(result.matches),
                "ground_truth_ranges": len(ground_truth), "min_similarity": min_similarity, "metrics": metrics,
                "note": "measured on a 5-file synthetic fixture (1 reference, 3 real-copy targets of decreasing "
                        "textual similarity, 1 unrelated target) — small-sample numbers, not a real-corpus "
                        "benchmark; the heavy-rename target is an intentional, stated miss"}
