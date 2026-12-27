"""Source acquisition: git URL / GitHub shorthand / local folder -> an isolated WORK COPY.

Honesty + safety contract
  * The origin is never modified: everything happens in a copy under ``work_root``.
  * Cloned code is untrusted data: hooks are disabled, submodules are not fetched, symlinks are not
    materialised, ``ext::`` style transports are refused, and nothing in the clone is ever executed.
  * A local folder is copied WITHOUT its ``.git``.  Its history comes over with ``git clone --no-local``, so the
    repository's config (which can name commands that git then runs), hooks and pointer files never reach the work
    copy, and no git command of ours writes to the source (a linked worktree's ``.git`` is a pointer into the
    developer's own repository).  Links and junctions that end outside the folder are left out and named in
    ``lineage``; the links that stay end inside the copy.
  * A local folder with uncommitted changes is analysed *with* those changes (the copy carries them as a
    baseline commit) and the fact is recorded in ``lineage``; a submodule that differs from the recorded
    commit counts, and changes that are only staged are named as not analysed.
"""
from __future__ import annotations

import os
import re
import shutil
import socket
import stat
import tempfile
import urllib.parse
import urllib.request
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Set, Tuple

from . import netaddr
from .util import run, safe_name

_IGNORE = shutil.ignore_patterns("node_modules", ".venv", "venv", "__pycache__", "target", "dist", "build",
                                 ".mypy_cache", ".pytest_cache", "*.pyc", ".tox", ".gradle")
#: junctions followed in one copy: folders that lead into one another multiply without bound otherwise
_MAX_JUNCTIONS = 500
#: variables that point git at a repository of their own (git sets them for a hook): our commands act on the folder we name
_GIT_LOCATION = ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
                 "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_PREFIX")
#: GIT_LFS_SKIP_SMUDGE: a repository names its own LFS server (.lfsconfig), so a checkout must not fetch from it (AC-1497)
_GIT_ENV = dict({k: v for k, v in os.environ.items() if k.upper() not in _GIT_LOCATION},
                GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="echo", GCM_INTERACTIVE="never", GIT_LFS_SKIP_SMUDGE="1")
_URL_RE = re.compile(r"^(https://|ssh://|git@|file://)")
_SHORTHAND_RE = re.compile(r"^(?:github:)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?$")
_NOHOOKS = None
_VERSION = None
ROOTS_ENV = "BTS_SBOM_ALLOWED_ROOTS"                 # os.pathsep-joined folders: when set, a local source (or file:// URL) must live inside one of them
PRIVATE_ENV = "BTS_OSS_ALLOW_PRIVATE_HOSTS"          # =1 lets a git URL point at a non-public host (a private git server on purpose)
_LOCAL_NAMES = ("localhost", "metadata.google.internal", "metadata")


def allowed_roots(env: Optional[Mapping[str, str]] = None) -> List[str]:
    """The declared source roots as real paths ([] = unrestricted, the trusted-operator mode of a localhost service)."""
    raw = (env if env is not None else os.environ).get(ROOTS_ENV, "")
    return [os.path.realpath(os.path.expanduser(p)) for p in raw.split(os.pathsep) if p.strip()]


def _inside(path: str, roots: List[str]) -> bool:
    real = os.path.realpath(path)
    for r in roots:
        try:
            if os.path.commonpath([real, r]) == r:
                return True
        except ValueError:                           # different drives
            continue
    return False


OUTSIDE_ROOTS = "refused source: local path is outside the declared roots (%s)" % ROOTS_ENV


def outside_roots(target: str) -> bool:
    """True when roots are declared and ``target`` would be read from this disk outside all of them (AC-1106), for the lanes that
    take a server path of their own instead of calling :func:`normalize_source` (OSS scan and precheck, book ingest).  Whatever is
    on disk is judged as a path however it is spelled, and so is anything that is not a remote URL, so a missing path outside
    the roots is not answered differently from an existing one."""
    roots = allowed_roots()
    if not roots or (not os.path.exists(target) and re.match(r"^(https?|ssh|git)://|^git@", target)):
        return False
    return not _inside(target, roots)


def public_address(host: str) -> Optional[bool]:
    """True/False for an IP literal (False for loopback, private, link-local incl. cloud metadata, CGNAT, reserved), None for a name.
    Legacy IPv4 spellings (decimal 2130706433, hex 0x7f000001, octal 0177.0.0.1, short 127.1) are literals too: they are what git/curl connect to."""
    ip = netaddr.parse_literal(host)
    return None if ip is None else netaddr.is_public(ip)


def _url_host(url: str) -> str:
    if url.startswith("git@"):                       # scp-like: git@host:owner/repo
        return url[4:].split(":", 1)[0]
    return urllib.parse.urlsplit(url).hostname or ""


def _check_git_host(url: str, env: Optional[Mapping[str, str]] = None) -> None:
    """Refuse a git URL whose host is a non-public IP literal or a local/metadata name (no DNS here: this is pure classification)."""
    if (env if env is not None else os.environ).get(PRIVATE_ENV) == "1" or url.startswith("file://"):
        return
    host = netaddr.normalize_host(_url_host(url))
    if host in _LOCAL_NAMES or host.endswith((".localhost", ".internal")) or public_address(host) is False:
        raise ValueError("refused source: %r is not a public host (set %s=1 to allow a private git server)" % (host, PRIVATE_ENV))


def _hooks_dir() -> str:
    global _NOHOOKS
    if _NOHOOKS is None:
        _NOHOOKS = tempfile.mkdtemp(prefix="bts_sbom_nohooks_")
    return _NOHOOKS


def normalize_source(src: str) -> Dict[str, str]:
    """Classify ``src`` -> {kind: git|local, url|path}. Refuses dangerous transports."""
    s = (src or "").strip()
    if not s:
        raise ValueError("empty source")
    if s.startswith("-") or "ext::" in s or s.lower().startswith(("fd::", "http://")):
        raise ValueError("refused source (unsafe transport or option-like value): %r" % s[:60])
    roots = allowed_roots()
    if _URL_RE.match(s):
        if s.startswith("file://"):                  # a file:// clone reads a local folder: the same boundary as a local path
            authority = urllib.parse.urlsplit(s).netloc
            if authority not in ("", "localhost"):    # the checked path and the executed URL must be the same thing: no remote authority
                raise ValueError("refused source: a file:// URL must not name a host (%r)" % authority[:40])
            local = urllib.request.url2pathname(urllib.parse.urlsplit(s).path)
            if roots and not _inside(local, roots):
                raise ValueError("refused source: file:// path is outside the declared roots (%s)" % ROOTS_ENV)
            if roots:                                    # clone follows a .git pointer and alternates: they are bounded too
                for repo in (local, local + ".git"):
                    if os.path.lexists(os.path.join(repo, ".git")) or os.path.isfile(os.path.join(repo, "HEAD")):
                        if not all(_inside(d, roots) for d in _git_data(repo) or []):
                            raise ValueError("refused source: the repository's git data lies outside the declared roots (%s)" % ROOTS_ENV)
        else:
            _check_git_host(s)
        return {"kind": "git", "url": s}
    if not os.path.exists(os.path.expanduser(s)):
        m = _SHORTHAND_RE.match(s)
        if m and not re.match(r"^[A-Za-z]:[\\/]", s):
            return {"kind": "git", "url": "https://github.com/%s/%s.git" % (m.group(1), m.group(2))}
    path = os.path.abspath(os.path.expanduser(s))
    if roots and not _inside(path, roots):
        raise ValueError("refused source: local path is outside the declared roots (%s)" % ROOTS_ENV)
    return {"kind": "local", "path": path}


#: the baseline snapshot commit carries no meaningful time: a fixed date makes the same input tree produce the same commit hash, so two
#: scans of byte-identical input no longer differ in ``bts-sbom:lineage:commit`` (QA-FMT-05). Identity is fixed in ``git()`` below.
SNAPSHOT_DATE = "2000-01-01T00:00:00+0000"
SNAPSHOT_KEY = "bts-sbom.snapshot"                  # the work copy's own config: which commit holds what was never committed


def git(path: str, *args: str, timeout: float = 180.0, env_extra: Optional[Mapping[str, str]] = None):
    return run(["git", "-C", path, "-c", "user.email=bts-sbom@local", "-c", "user.name=bts-sbom",
                "-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + _hooks_dir(), "-c", "core.fsmonitor=false", *args],
               timeout=timeout, env=dict(_GIT_ENV, **env_extra) if env_extra else _GIT_ENV)


def without_credentials(url: str) -> str:
    """A remote URL without its ``user:token@`` part."""
    return re.sub(r"^([A-Za-z][A-Za-z0-9+.-]*://)[^/]*@", r"\1", url)


def head(path: str) -> Dict[str, str]:
    rc, out, _ = git(path, "rev-parse", "HEAD")
    rc2, rem, _ = git(path, "config", "--get", "remote.origin.url")
    rc3, br, _ = git(path, "rev-parse", "--abbrev-ref", "HEAD")
    return {"commit": out.strip() if rc == 0 else "", "remote": without_credentials(rem.strip()) if rc2 == 0 else "",
            "branch": br.strip() if rc3 == 0 else ""}


def within(path: str, folder: str) -> bool:
    """True when ``path``, with links and junctions resolved, lies inside ``folder``."""
    return _inside(path, [os.path.realpath(folder)])


def _git_version() -> Tuple[int, int]:
    global _VERSION
    if _VERSION is None:
        m = re.search(r"(\d+)\.(\d+)", run(["git", "--version"], env=_GIT_ENV)[1])
        _VERSION = (int(m.group(1)), int(m.group(2))) if m else (0, 0)
    return _VERSION


def git_as_it_is(path: str) -> Optional[Tuple[List[str], Dict[str, str]]]:
    """``(command prefix, environment)`` for the few git commands that have to run in a source folder as it is (status, log,
    blame, apply): every command the repository's OWN configuration could make git run is switched off (filters, external diff
    and textconv, merge drivers, fsmonitor, hooks, signature checks) and no transport is allowed, so a partial clone cannot fetch
    lazily (that runs the remote's configured command).  None: this git cannot switch them off, so nothing must run."""
    env = dict(_GIT_ENV, GIT_ALLOW_PROTOCOL="none", GIT_NO_LAZY_FETCH="1")
    off = [("core.fsmonitor", "false"), ("core.hooksPath", _hooks_dir()), ("log.showSignature", "false")]
    listing = ["git", "-C", path, "config", "-z", "--name-only", "--get-regexp", r"^(filter|diff|merge)\."]
    rc, out, _ = run(listing[:4] + ["--show-scope"] + listing[4:], env=env)
    fields = out.split("\0") if rc == 0 else []
    keys = [k for s, k in zip(fields[0::2], fields[1::2]) if s in ("local", "worktree")]     # the operator's global ones stay
    if rc not in (0, 1):                                             # a git without --show-scope: switch every one off
        keys = [k for k in run(listing, env=env)[1].split("\0") if k]
    for key in keys:
        if key == "diff.external" or key.rsplit(".", 1)[-1] in ("clean", "smudge", "process", "textconv", "command", "driver"):
            off.append((key, ""))
            if key.startswith("filter."):
                off.append((key.rsplit(".", 1)[0] + ".required", "false"))
    spelled = [(k, v) for k, v in off if "=" in k]                    # "-c a=b.clean=" would mean something else
    if spelled and _git_version() < (2, 31):
        return None
    start = int(env.get("GIT_CONFIG_COUNT") or 0)
    for i, (key, value) in enumerate(spelled, start):
        env["GIT_CONFIG_KEY_%d" % i], env["GIT_CONFIG_VALUE_%d" % i] = key, value
    if spelled:
        env["GIT_CONFIG_COUNT"] = str(start + len(spelled))
    return ["git"] + [x for k, v in off if "=" not in k for x in ("-c", "%s=%s" % (k, v))], env


def _force_remove(func, path, _exc) -> None:
    """git marks object files read-only; on Windows that makes plain rmtree fail silently (-> leaked, PID-suffixed copies)."""
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def _unique_dest(work_root: str, name: str) -> str:
    dest = os.path.join(work_root, name)
    if os.path.exists(dest):
        shutil.rmtree(dest, onerror=_force_remove)
    if os.path.exists(dest):                       # locked leftovers (Windows) -> unique name
        dest = "%s_%d" % (dest, os.getpid())
    return dest


def _resolve_for_clone(url: str, env: Optional[Mapping[str, str]] = None) -> Tuple[str, str]:
    """(refused_address, pin_address) for a git host NAME. ``refused_address`` is the first non-public address it resolves to ('' = none);
    ``pin_address`` is the public address git must connect to (see the clone command: DNS rebinding between this check and git's own
    later resolution is closed by pinning). A resolver failure is not a refusal: git will fail on its own; only positive evidence of an
    internal target blocks the clone. IP literals were classified without DNS and need no pin."""
    if (env if env is not None else os.environ).get(PRIVATE_ENV) == "1" or url.startswith("file://"):
        return "", ""
    host = _url_host(url)
    if not host or public_address(host) is not None:
        return "", ""
    try:
        infos = socket.getaddrinfo(host, None)
    except (OSError, UnicodeError):
        return "", ""
    pin = ""
    for info in infos:
        addr = str(info[4][0])
        if public_address(addr) is False:
            return addr, ""
        if not pin or (":" in pin and ":" not in addr):          # prefer IPv4 for the pin
            pin = addr
    return "", pin


def _resolves_privately(url: str, env: Optional[Mapping[str, str]] = None) -> str:
    """The first non-public address a git host NAME resolves to ('' = fine or undecidable)."""
    return _resolve_for_clone(url, env)[0]


def _curl_pin(url: str, pin: str) -> List[str]:
    """``-c http.curloptResolve=host:port:ip`` for an https clone: git (libcurl) then connects to the address that was just checked."""
    if not pin or not url.startswith("https://"):
        return []
    parts = urllib.parse.urlsplit(url)
    return ["-c", "http.curloptResolve=%s:%d:%s" % (parts.hostname, parts.port or 443, pin)]


# ------------------------------------------------------------------ the work copy of a local folder
#: git reads only objects and refs out of a source; ``--no-local`` makes clone go through git-upload-pack, the one command git
#: documents as safe to point at an untrusted repository
_HISTORY_CLONE = ["-c", "protocol.ext.allow=never", "-c", "protocol.file.allow=always", "-c", "core.fsmonitor=false",
                  "-c", "safe.directory=*", "clone", "--no-local", "--no-checkout", "--quiet"]


def _read_git(path: str, *args: str):
    """A read-only git command (rev-parse, config, symbolic-ref) in a SOURCE folder; none of these runs a configured command."""
    return run(["git", "-C", path, "-c", "safe.directory=*", "-c", "core.fsmonitor=false", *args], env=_GIT_ENV)


def _git_data(path: str) -> Optional[List[str]]:
    """The folders git reads for the repository at ``path``: git dir, common dir and alternate object stores.  None: unreadable."""
    rc, out, _ = _read_git(path, "rev-parse", "--absolute-git-dir", "--git-common-dir")
    lines = out.strip().splitlines()
    if rc != 0 or len(lines) != 2:
        return None
    dirs = [lines[0], os.path.join(path, lines[1])]
    stores = [os.path.join(dirs[1], "objects")]
    for store in stores:                                                # a store may name further ones; the list is bounded
        try:
            with open(os.path.join(store, "info", "alternates"), "r", encoding="utf-8", errors="replace") as fh:
                named = [line.strip() for line in fh if line.strip() and not line.startswith("#")]
        except OSError:
            continue
        for entry in named[:max(0, 20 - len(stores))]:                  # a quoted entry is not parsed here: treated as outside
            stores.append(os.sep if entry.startswith('"') else os.path.join(store, entry))
    return dirs + stores[1:]


def _real(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


def _names_back(gitdir: str, common: str, src: str) -> bool:
    """True for a submodule checkout or a linked worktree, whose ``.git`` points outside the folder: the repository's OWN record
    must name ``src`` back, so a hand-written pointer cannot pull another repository into the work copy."""
    if _real(gitdir) == _real(common):                                    # submodule: <git dir>/config core.worktree
        # run inside that git dir: ``git config`` looks for a repository where it starts, and a broken one there is fatal
        rc, out, _ = run(["git", "config", "--file", os.path.join(gitdir, "config"), "--get", "core.worktree"],
                         cwd=gitdir, env=_GIT_ENV)
        return rc == 0 and _real(os.path.join(gitdir, out.strip())) == _real(src)
    if _real(os.path.dirname(gitdir)) != _real(os.path.join(common, "worktrees")):
        return False
    try:                                                                # linked worktree: <common>/worktrees/<name>/gitdir
        with open(os.path.join(gitdir, "gitdir"), "r", encoding="utf-8", errors="replace") as fh:
            back = fh.read().strip()
    except OSError:
        return False
    return _real(os.path.join(gitdir, back)) == _real(os.path.join(src, ".git"))


def _history_refusal(src: str) -> Optional[str]:
    """None: ``src`` is a work tree whose own history may be read.  "": not a repository.  Otherwise why it is not read."""
    if not os.path.lexists(os.path.join(src, ".git")):
        return ""
    data = _git_data(src)
    if data is None:
        return "the folder's .git could not be read"
    gitdir, common = data[0], data[1]
    if not (within(gitdir, src) and within(common, src)) and not _names_back(gitdir, common, src):
        return "its .git points to a repository that does not name this folder back"
    roots = allowed_roots()
    if roots and not all(_inside(d, roots) for d in data):
        return "its git data lies outside the declared roots (%s)" % ROOTS_ENV
    return None


def _bring_history(src: str, dest: str) -> str:
    """Clone the source's commits and refs into the (new) work copy, without a checkout.  "" = done, else why not."""
    env = dict(_GIT_ENV, GIT_ALLOW_PROTOCOL="file", GIT_NO_LAZY_FETCH="1")     # local objects only, nothing fetched for it
    rc, _, _ = run(["git", "-c", "core.hooksPath=" + _hooks_dir(), *_HISTORY_CLONE, "--", src, dest], timeout=600, env=env)
    if rc != 0:
        shutil.rmtree(dest, onerror=_force_remove)
        return "git could not clone it"          # git's message holds server paths, and lineage goes into the SBOM
    for key in ("core.autocrlf", "core.eol", "core.safecrlf", "core.symlinks", "core.filemode"):     # how the files are written
        rc, out, _ = _read_git(src, "config", "--local", "--get", key)
        if rc == 0 and out.strip().lower() in ("true", "false", "input", "lf", "crlf", "native", "warn"):
            git(dest, "config", key, out.strip())
    rc, out, _ = _read_git(src, "config", "--get", "remote.origin.url")
    if rc == 0 and out.strip():
        git(dest, "remote", "set-url", "origin", without_credentials(out.strip()))
    else:                                             # no remote: forget the source path, keep every branch the clone brought
        git(dest, "config", "--remove-section", "remote.origin")          # ("remote remove" would delete their refs too)
        rc, branch, _ = git(dest, "symbolic-ref", "-q", "--short", "HEAD")
        if rc == 0:
            git(dest, "config", "--remove-section", "branch." + branch.strip())
    if _read_git(src, "symbolic-ref", "-q", "HEAD")[0] != 0:           # a detached source stays detached
        rc, out, _ = _read_git(src, "rev-parse", "--verify", "-q", "HEAD")
        if rc == 0:
            git(dest, "update-ref", "--no-deref", "HEAD", out.strip())
    git(dest, "reset", "-q")                                            # index = HEAD; the files are copied in next
    # what the source's index leaves out of its own status (a sparse checkout, a locally edited file it was told to ignore)
    # is left out here too: otherwise it reads as deleted or changed, and the snapshot commits that
    rc, out, _ = _read_git(src, "ls-files", "-v", "-z")
    entries = [(e[:1], e[2:]) for e in out.split("\0") if len(e) > 2] if rc == 0 else []
    _hide_from_git(dest, [path for tag, path in entries if tag.upper() == "S"])
    _hide_from_git(dest, [path for tag, path in entries if tag.islower()], "--assume-unchanged")
    return ""


def _submodules_changed(repo: str, depth: int = 0) -> Optional[bool]:
    """True when a submodule checked out under ``repo`` (a source work tree) is at another commit than the recorded one or holds
    changes.  The work copy has no submodule ``.git``, so its own status cannot see that.  Each repository is asked with its own
    commands switched off and without writing to it.  None: it could not be checked."""
    safe = git_as_it_is(repo)
    if safe is None or depth > 10:
        return None
    rc, out, _ = run(safe[0] + ["-C", repo, "ls-tree", "-r", "-z", "HEAD"], env=safe[1])
    if rc != 0:                                                         # no commit yet: nothing is recorded to differ from
        return False if run(safe[0] + ["-C", repo, "rev-parse", "--verify", "-q", "HEAD"], env=safe[1])[0] != 0 else None
    unknown = False
    for meta, _, rel in (entry.partition("\t") for entry in out.split("\0")):
        if not meta.startswith("160000 "):
            continue
        sub = os.path.join(repo, rel)
        if not os.path.isdir(sub) or not within(sub, repo):
            continue                        # gone, or a link out of the folder: the copy's status and the link report say so
        if not os.path.lexists(os.path.join(sub, ".git")):
            unknown = unknown or bool(os.listdir(sub))                      # files with no repository to compare them with
            continue
        inner = git_as_it_is(sub) if _history_refusal(sub) is None else None
        if inner is None:
            unknown = True
            continue
        command, env = inner
        rc, now, _ = run(command + ["-C", sub, "rev-parse", "--verify", "-q", "HEAD"], env=env)
        rc2, state, _ = run(command + ["--no-optional-locks", "-C", sub, "status", "--porcelain", "--untracked-files=normal",
                                       "--ignore-submodules=all"], env=env)
        if rc != 0 or rc2 != 0:
            unknown = True
            continue
        if now.strip() != meta.split()[2] or state.strip():
            return True
        deeper = _submodules_changed(sub, depth + 1)
        if deeper:
            return True
        unknown = unknown or deeper is None
    return None if unknown else False


def _staged_changes(repo: str) -> bool:
    """True when the source's index differs from its HEAD.  The work copy holds the files on disk, not that index."""
    safe = git_as_it_is(repo)
    if safe is None:
        return False
    rc, _, _ = run(safe[0] + ["-C", repo, "diff", "--cached", "--quiet", "--no-ext-diff", "--ignore-submodules=all", "HEAD", "--"],
                   env=safe[1])
    return rc == 1


def _copy_failure(exc: OSError, root: str) -> str:
    """What could not be copied, relative to the folder (copytree collects one (from, to, why) row for each file)."""
    rows = exc.args[0] if isinstance(exc, shutil.Error) and exc.args and isinstance(exc.args[0], list) else []
    if not rows:
        return type(exc).__name__
    return "%d file(s), the first is %s" % (len(rows), os.path.relpath(rows[0][0], root).replace(os.sep, "/")[:200])


def _reparse_kind(st: os.stat_result) -> str:
    """"link" for a symbolic link, "junction" for another Windows reparse point, "" for a plain file or folder."""
    if stat.S_ISLNK(st.st_mode):
        return "link"
    return "junction" if getattr(st, "st_file_attributes", 0) & 0x400 else ""          # 0x400 = FILE_ATTRIBUTE_REPARSE_POINT


def _link_kinds(folder: str) -> Dict[str, str]:
    """name -> kind for the links and junctions of ``folder``, from its own listing: no further question per entry."""
    with os.scandir(folder) as entries:
        return {e.name: kind for e in entries for kind in [_reparse_kind(e.stat(follow_symlinks=False))] if kind}


def _holders(real: str) -> Set[str]:
    """``real`` and every folder above it."""
    out = {real}
    while os.path.dirname(real) != real:
        real = os.path.dirname(real)
        out.add(real)
    return out


def _copy_filter(root: str, left_out: List[str], outside: List[str]):
    """copytree ``ignore``: build folders, every git directory or pointer, links that lead out of the source folder, a junction
    to nothing, a junction back into a folder that is being copied (it would be copied for ever), and junctions beyond the
    limit, which are named with the links that were not followed.  Two junctions to one folder are both copied, as they read."""
    followed = 0
    # for each folder being copied: its real path, and every folder that holds it or holds a folder it was reached through - a
    # junction to one of those would be copied for ever.  Carried down the recursion, so no folder's path is walked again.
    seen: Dict[str, Tuple[str, FrozenSet[str]]] = {}
    jumped: Dict[str, str] = {}                        # a junction being followed -> the folder it leads to

    def ignore(folder: str, names: List[str]) -> set:
        nonlocal followed
        above = seen.get(os.path.dirname(folder))      # paths as the disk spells them: case-folding would merge the FOO
        if above is None:                              # and foo of a case-sensitive folder into one
            real = os.path.realpath(folder)
            held = frozenset(_holders(real))
        elif folder in jumped:
            real = jumped[folder]
            held = above[1] | _holders(real)
        else:
            real = os.path.join(above[0], os.path.basename(folder))
            held = above[1] | {real}
        seen[folder] = (real, held)
        kinds = _link_kinds(folder)
        skip = set(_IGNORE(folder, names))
        for n in names:
            path = os.path.join(folder, n)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if n.lower().rstrip(" .") == ".git":
                skip.add(n)
                continue
            kind = "" if n in skip else kinds.get(n, "")
            target = os.path.realpath(path) if kind else ""          # asked once: a junction-ridden path is slow to resolve
            if kind and not _inside(target, [root]):
                skip.add(n)
                outside.append(rel + ("/" if os.path.isdir(path) else ""))
            elif kind == "junction" and not os.path.isdir(path):
                skip.add(n)                 # it leads to nothing
            elif kind == "junction":
                if target in held:
                    skip.add(n)             # what it holds is being copied already, at its own path
                elif followed >= _MAX_JUNCTIONS:
                    skip.add(n)
                    outside.append(rel + "/")
                else:
                    followed += 1
                    jumped[path] = target
            if n in skip:
                left_out.append(rel)
        return skip
    return ignore


def _confine_links(root: str, dest: str) -> List[str]:
    """A copied link that does not end at the same place INSIDE the copy (an absolute link, or one that leaves and comes back) is
    rewritten to end there, so that neither a read nor a patch goes through it to the source.  Returns the rewritten paths."""
    changed: List[str] = []
    base = os.path.realpath(dest)
    for folder, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d != ".git"]
        for n in dirs + files:
            link = os.path.join(folder, n)
            if not os.path.islink(link):
                continue
            rel = os.path.relpath(link, base)
            target = os.path.realpath(os.path.join(root, rel))
            want = os.path.join(base, os.path.relpath(target, root))
            if os.path.realpath(link) == os.path.realpath(want):
                continue
            os.unlink(link)
            os.symlink(os.path.relpath(want, folder), link, target_is_directory=os.path.isdir(target))
            changed.append(rel.replace(os.sep, "/"))
    return changed


def _hide_from_git(dest: str, rels: List[str], flag: str = "--skip-worktree") -> None:
    """Tracked files that the copy leaves out or rewrote are not reported (or committed) as changes of the source."""
    for i in range(0, len(rels), 100):
        _, out, _ = git(dest, "--literal-pathspecs", "ls-files", "-z", "--", *rels[i:i + 100])
        tracked = [f for f in out.split("\0") if f]
        for j in range(0, len(tracked), 100):
            git(dest, "update-index", flag, "--", *tracked[j:j + 100])


def prepare(src: str, work_root: str, *, ref: Optional[str] = None, depth: int = 200,
            name: Optional[str] = None) -> Dict[str, Any]:
    """Return {ok, path, kind, name, lineage} or {ok: False, error}. Always a copy under work_root."""
    try:
        spec = normalize_source(src)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    if shutil.which("git") is None and spec["kind"] == "git":
        return {"ok": False, "error": "git is not installed"}
    pin = ""
    if spec["kind"] == "git":
        resolved, pin = _resolve_for_clone(spec["url"])               # before anything is created under work_root
        if resolved:
            return {"ok": False, "error": "refused source: %r resolves to a non-public address (%s); set %s=1 to allow a private git server" % (_url_host(spec["url"]), resolved, PRIVATE_ENV)}
    os.makedirs(work_root, exist_ok=True)
    base = spec.get("url") or spec["path"]
    nm = safe_name(name or os.path.basename(base.rstrip("/\\")).replace(".git", "") or "project")
    dest = _unique_dest(work_root, nm)

    if spec["kind"] == "git":
        cmd = ["git"] + _curl_pin(spec["url"], pin) + ["-c", "core.hooksPath=" + _hooks_dir(), "-c", "core.symlinks=false",
               "-c", "core.autocrlf=false", "-c", "protocol.ext.allow=never", "clone", "--no-tags",
               "--no-recurse-submodules", "--depth", str(depth)]
        if ref:
            cmd += ["--branch", ref]
        cmd += ["--", spec["url"], dest]
        rc, _, err = run(cmd, timeout=600, env=_GIT_ENV)
        if rc != 0:
            shutil.rmtree(dest, ignore_errors=True)
            return {"ok": False, "error": "git clone failed: " + err.strip()[-300:]}
        lin = head(dest)
        lin.update(source=without_credentials(spec["url"]), ref=ref or "")
        return {"ok": True, "path": dest, "kind": "git", "name": nm, "lineage": lin}

    p = spec["path"]
    if not os.path.exists(p):
        return {"ok": False, "error": "path does not exist: %s" % p}
    outside: List[str] = []                                          # links that lead out of the folder: not read
    unread = ""                                                      # why a repository's history was not brought over
    brought = False                                                  # the work copy holds the source's own history
    origin_commit = ""                                              # the SOURCE repository's real HEAD (read before any snapshot commit exists)
    if os.path.isfile(p):
        os.makedirs(dest)
        shutil.copy2(p, dest)
        kind = "local-file"
    else:
        root = os.path.realpath(p)
        refusal = _history_refusal(root) if shutil.which("git") else ""
        if refusal is None:
            unread = _bring_history(root, dest)
            brought = not unread
            if unread:                                              # the folder's own HEAD may still be named
                rc, out, _ = _read_git(root, "rev-parse", "--verify", "-q", "HEAD")
                origin_commit = out.strip() if rc == 0 else ""
        else:
            unread = refusal
        left_out: List[str] = []
        try:
            shutil.copytree(root, dest, ignore=_copy_filter(root, left_out, outside), symlinks=True, dirs_exist_ok=True)
            rewritten = _confine_links(root, dest)
        except OSError as exc:                                  # shutil.Error is one: an unreadable or locked file, a link
            shutil.rmtree(dest, onerror=_force_remove)
            return {"ok": False, "error": "the folder could not be copied: " + _copy_failure(exc, root)}
        if brought:
            _hide_from_git(dest, left_out + rewritten)
        kind = "local-copy"
    dirty = False
    submodules: Optional[bool] = False
    if shutil.which("git"):
        fresh = not os.path.isdir(os.path.join(dest, ".git"))
        if fresh:
            git(dest, "init", "-q")
        else:
            rc, st, _ = git(dest, "status", "--porcelain", "--untracked-files=normal")
            dirty = rc == 0 and bool(st.strip())
            origin_commit = head(dest).get("commit", "")
        if brought:
            submodules = _submodules_changed(root)
            dirty = dirty or bool(submodules)
        git(dest, "add", "-A")
        if fresh or dirty or not origin_commit:                     # the snapshot commit only carries uncommitted / non-git content; a clean repo needs none
            git(dest, "commit", "-q", "--allow-empty", "-m", "bts-sbom: baseline snapshot of work copy",
                env_extra={"GIT_AUTHOR_DATE": SNAPSHOT_DATE, "GIT_COMMITTER_DATE": SNAPSHOT_DATE})
            git(dest, "config", SNAPSHOT_KEY, head(dest)["commit"])     # a push leaves this commit out (deliver)
    lin = head(dest)
    unknown = bool(unread) or (submodules is None and not dirty)
    lin.update(source=p, uncommitted_changes_included=None if unknown else dirty)    # None: it could not be established
    if submodules is None:
        lin["submodules"] = "not compared with the recorded commit"
    if brought and not dirty and _staged_changes(root):
        lin["staged_changes"] = "not analysed: only the index differs from the commit"
    if origin_commit:                                               # provenance names the revision a reader can actually check out
        if lin.get("commit") and lin["commit"] != origin_commit:
            lin["snapshot_commit"] = lin["commit"]                  # work-copy-only commit that holds the uncommitted changes (never fetchable)
        lin["commit"] = origin_commit
    if outside:
        lin["links_not_followed"] = ", ".join(sorted(outside))
    if unread:
        lin["history"] = "not read: " + unread
    return {"ok": True, "path": dest, "kind": kind, "name": nm, "lineage": lin, "links_not_followed": sorted(outside)}


__all__ = ["prepare", "normalize_source", "git", "git_as_it_is", "head", "within", "without_credentials"]
