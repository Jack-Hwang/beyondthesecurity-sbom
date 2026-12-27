"""The analysis work copy: nothing from outside the source folder comes in through a link, no command named by the source's git
config runs, nothing is written back into the source, no server a repository names is called, the lineage does not call
a changed submodule clean and no fix is called applied unless it is committed (AC-1493..1502)."""
from __future__ import annotations

import http.server
import json
import os
import shutil
import subprocess
import sys
import threading

import pytest

from bts_sbom_app import deliver, engine, gaps, patch, pipeline, remediate, sbom, workspace
from bts_sbom_app.sblo import provenance, sblo_cli
from conftest import FakeScanner, run_git

PLAN = {"status": "upgrade", "ecosystem": "PyPI", "component": "requests", "current_version": "2.19.1", "safe_version": "2.31.0",
        "files": ["requirements.txt"]}
REQ = "requests==2.19.1\n"
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _put(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _link(target, path):
    try:
        os.symlink(str(target), str(path), target_is_directory=os.path.isdir(str(target)))
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links cannot be created here")


def _junction(target, path):
    if os.name != "nt":
        pytest.skip("junctions exist on Windows only")
    import _winapi
    _winapi.CreateJunction(str(target), str(path))


def _texts(folder) -> str:
    """Every byte a reader of the work copy could get, links followed."""
    out = []
    for dp, dns, fns in os.walk(folder, followlinks=True):
        dns[:] = [d for d in dns if d != ".git"]
        for fn in fns:
            with open(os.path.join(dp, fn), encoding="utf-8", errors="replace") as fh:
                out.append(fh.read())
    return "\n".join(out)


def _repo(path, files):
    for rel, text in files.items():
        _put(path / rel, text)
    run_git(str(path), "init", "-q", "-b", "main")
    run_git(str(path), "add", "-A")
    run_git(str(path), "commit", "-q", "-m", "base")
    return path


def _state(repo):
    return {"head": run_git(str(repo), "rev-parse", "HEAD"), "branch": run_git(str(repo), "rev-parse", "--abbrev-ref", "HEAD"),
            "status": run_git(str(repo), "status", "--porcelain"), "refs": run_git(str(repo), "for-each-ref")}


def _hostile_config(gitdir, marks):
    """Every command a repository's own config can make git run while it is read, committed to or diffed."""
    def mark(n):
        return (marks / n).as_posix()

    marks.mkdir(exist_ok=True)
    with open(os.path.join(gitdir, "config"), "a", encoding="utf-8", newline="\n") as fh:
        fh.write('[core]\n\tfsmonitor = "touch %s; false"\n' % mark("fsmonitor"))
        fh.write('[filter "evil"]\n\tclean = "touch %s; cat"\n\tsmudge = "touch %s; cat"\n' % (mark("clean"), mark("smudge")))
        fh.write('[diff "evil"]\n\ttextconv = "touch %s; cat"\n' % mark("textconv"))
        fh.write('[diff]\n\texternal = "touch %s; true"\n' % mark("external"))


# ------------------------------------------------------------------ links (AC-1493)
@pytest.mark.parametrize("spelling", ["absolute", "relative"])
def test_a_link_out_of_the_source_folder_is_not_copied_and_is_named(spelling, tmp_path):
    """AC: BSA-AC-1493"""
    outside = tmp_path / "outside" / "secret.txt"
    _put(outside, "leaked-from-outside==1.0\n")
    proj = tmp_path / "proj"
    _put(proj / "app.py", "x = 1\n")
    _link(outside if spelling == "absolute" else os.path.join("..", "outside", "secret.txt"), proj / "requirements.txt")
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    assert res["ok"], res
    assert res["links_not_followed"] == ["requirements.txt"] and res["lineage"]["links_not_followed"] == "requirements.txt"
    assert not os.path.lexists(os.path.join(res["path"], "requirements.txt")) and "leaked-from-outside" not in _texts(res["path"])


def test_a_junction_out_of_the_source_folder_is_not_copied(tmp_path):
    """AC: BSA-AC-1493"""
    _put(tmp_path / "outside" / "dir" / "requirements.txt", "leaked-from-outside==1.0\n")
    proj = tmp_path / "proj"
    _put(proj / "app.py", "x = 1\n")
    _junction(tmp_path / "outside" / "dir", proj / "vendored")
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    assert res["ok"] and res["links_not_followed"] == ["vendored/"]
    assert "leaked-from-outside" not in _texts(res["path"])


def test_a_junction_back_to_its_parent_does_not_copy_for_ever(tmp_path):
    """AC: BSA-AC-1493"""
    proj = tmp_path / "proj"
    _put(proj / "sub" / "app.py", "x = 1\n")
    _junction(proj, proj / "sub" / "loop")
    _junction(proj / "sub", proj / "sub" / "again")          # a parent that is not the folder itself
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    assert res["ok"], res
    assert res["links_not_followed"] == [] and not os.path.lexists(os.path.join(res["path"], "sub", "loop"))
    assert not os.path.lexists(os.path.join(res["path"], "sub", "again"))


def test_an_in_folder_link_is_patched_in_the_work_copy_only(tmp_path):
    """AC: BSA-AC-1493"""
    proj = tmp_path / "proj"
    _put(proj / "reqs" / "base.txt", REQ)
    _link(proj / "reqs" / "base.txt", proj / "requirements.txt")          # absolute: it names the SOURCE file
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    base = workspace.head(res["path"])["commit"]
    out = patch.apply(res["path"], [dict(PLAN)], approved=True)
    assert out["status"] == "applied" and out["changed_files"] == ["reqs/base.txt"] and out["commit"], out
    assert "+requests==2.31.0" in patch.diff(res["path"], base)["patch"]
    assert (proj / "reqs" / "base.txt").read_text(encoding="utf-8") == REQ and res["links_not_followed"] == []


def test_a_patch_is_never_written_through_a_link_out_of_the_work_copy(tmp_path):
    """AC: BSA-AC-1493"""
    outside = tmp_path / "outside.txt"
    _put(outside, REQ)
    work = tmp_path / "copy"
    work.mkdir()
    _link(outside, work / "requirements.txt")
    out = patch.apply(str(work), [dict(PLAN)], approved=True)
    assert outside.read_text(encoding="utf-8") == REQ
    assert [r["status"] for r in out["results"]] == ["blocked"] and out["status"] == "nothing_applied"


class _CleanScanner(FakeScanner):
    """A scanner that looked at everything it was given and found nothing."""

    def scan(self, path, **kw):
        out = super().scan(path, **kw)
        out["completeness"] = {"data_status": "complete", "vulnerability_presence": "none"}
        return out


@pytest.mark.parametrize("name,status,presence", [("requirements.txt", "query_missing", "unknown"), ("NOTES.md", "complete", "none")])
def test_a_link_that_could_hold_dependencies_leaves_the_coverage_partial(name, status, presence, tmp_path, world):
    """AC: BSA-AC-1493"""
    _put(tmp_path / "outside" / "x.txt", REQ)
    proj = tmp_path / "proj"
    _put(proj / "lib" / "requirements.txt", "click==8.1.0\n")
    _link(tmp_path / "outside" / "x.txt", proj / name)
    rec = pipeline.run_project(str(proj), work_root=str(tmp_path / "work"), out_dir=str(tmp_path / "out"), use_llm=False,
                               scanner=_CleanScanner(), run_arch=False, cache_dir=str(tmp_path / "cache"))
    assert rec["error"] is None, rec["stage_errors"]
    assert (rec["engine"]["data_status"], rec["engine"]["vulnerability_presence"]) == (status, presence)
    listed = [g for g in gaps.of(rec) if "links leading outside" in g["detail"]]
    assert bool(listed) == (status == "query_missing"), gaps.of(rec)
    cdx = json.loads(open(rec["artifacts"]["cdx"], encoding="utf-8").read())
    assert {"name": "bts-sbom:lineage:links_not_followed", "value": name} in cdx["metadata"]["properties"]


# ------------------------------------------------------------------ git sources (AC-1494)
def test_a_source_repositorys_own_config_runs_nothing(tmp_path):
    """AC: BSA-AC-1494"""
    proj = _repo(tmp_path / "proj", {"requirements.txt": REQ})
    _put(proj / ".gitattributes", "*.txt filter=evil diff=evil\n")
    _put(proj / "extra.txt", "uncommitted\n")                            # so the snapshot commit runs too
    _hostile_config(str(proj / ".git"), tmp_path / "marks")
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    base = workspace.head(res["path"])["commit"]
    out = patch.apply(res["path"], [dict(PLAN)], approved=True)
    assert out["status"] == "applied" and "+requests==2.31.0" in patch.diff(res["path"], base)["patch"]
    assert patch.revert(res["path"], base)
    assert os.listdir(tmp_path / "marks") == []
    assert res["lineage"]["uncommitted_changes_included"] is True and "history" not in res["lineage"]


def test_a_linked_worktree_is_analysed_without_touching_the_developers_repository(tmp_path):
    """AC: BSA-AC-1494"""
    main = _repo(tmp_path / "main", {"requirements.txt": REQ})
    wt = tmp_path / "wt"
    run_git(str(main), "worktree", "add", "-q", "-b", "feature", str(wt))
    _put(wt / "notes.txt", "my draft\n")                                  # uncommitted work of the developer
    before, main_before = _state(wt), _state(main)
    res = workspace.prepare(str(wt), str(tmp_path / "work"))
    out = patch.apply(res["path"], [dict(PLAN)], approved=True)
    assert out["status"] == "applied" and out["commit"]
    assert _state(wt) == before and _state(main) == main_before
    assert res["lineage"]["commit"] == before["head"].strip() and res["lineage"]["branch"] == "feature"
    assert res["lineage"]["uncommitted_changes_included"] is True and "history" not in res["lineage"]


@pytest.mark.parametrize("started_in", ["its own folder", "a folder with a broken .git"])
def test_a_submodule_checkout_keeps_its_history(started_in, tmp_path, monkeypatch):
    """AC: BSA-AC-1494"""
    lib = _repo(tmp_path / "lib", {"requirements.txt": REQ})
    app = _repo(tmp_path / "app", {"main.py": "x = 1\n"})
    run_git(str(app), "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(lib), "lib")
    run_git(str(app), "commit", "-q", "-m", "add lib")
    sub_head = run_git(str(app / "lib"), "rev-parse", "HEAD").strip()
    if started_in != "its own folder":          # where the service was started is no part of the question
        _put(tmp_path / "started" / ".git", "gitdir: %s\n" % (tmp_path / "gone").as_posix())
        monkeypatch.chdir(tmp_path / "started")
    res = workspace.prepare(str(app / "lib"), str(tmp_path / "work"))
    assert res["lineage"]["commit"] == sub_head and "history" not in res["lineage"], res["lineage"]
    assert res["lineage"]["uncommitted_changes_included"] is False


def test_a_git_pointer_that_the_repository_does_not_name_back_brings_nothing(tmp_path):
    """AC: BSA-AC-1494"""
    victim = _repo(tmp_path / "victim", {"private.txt": "another project's history\n"})
    proj = tmp_path / "proj"
    _put(proj / "requirements.txt", REQ)
    _put(proj / ".git", "gitdir: %s\n" % str(victim / ".git").replace("\\", "/"))
    before = _state(victim)
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    assert res["ok"] and "does not name this folder back" in res["lineage"]["history"]
    assert "private.txt" not in run_git(res["path"], "log", "--all", "--name-only", "--format=")
    assert _state(victim) == before and res["lineage"]["uncommitted_changes_included"] is None


def test_git_data_outside_the_declared_roots_is_not_read(tmp_path, monkeypatch):
    """AC: BSA-AC-1494"""
    main = _repo(tmp_path / "elsewhere" / "main", {"requirements.txt": REQ})
    wt = tmp_path / "allowed" / "wt"
    run_git(str(main), "worktree", "add", "-q", "-b", "feature", str(wt))
    monkeypatch.setenv(workspace.ROOTS_ENV, str(tmp_path / "allowed"))
    res = workspace.prepare(str(wt), str(tmp_path / "work"))
    assert res["ok"] and "outside the declared roots" in res["lineage"]["history"]
    assert run_git(res["path"], "log", "--all", "--format=%s").split() == "bts-sbom: baseline snapshot of work copy".split()


def test_a_tracked_build_folder_is_left_out_without_looking_like_a_change(tmp_path):
    """AC: BSA-AC-1494"""
    proj = _repo(tmp_path / "proj", {"requirements.txt": REQ, "build/out.txt": "artifact\n"})
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    assert res["lineage"]["uncommitted_changes_included"] is False and not os.path.exists(os.path.join(res["path"], "build"))
    assert run_git(res["path"], "status", "--porcelain") == ""


def test_a_sparse_checkout_and_locally_hidden_edits_are_not_changes(tmp_path):
    """AC: BSA-AC-1494"""
    proj = _repo(tmp_path / "mono", {"app/requirements.txt": REQ, "other/big.txt": "x\n", "app/settings.ini": "a=1\n"})
    run_git(str(proj), "sparse-checkout", "set", "app")
    run_git(str(proj), "update-index", "--assume-unchanged", "app/settings.ini")
    _put(proj / "app" / "settings.ini", "a=local-only\n")
    assert run_git(str(proj), "status", "--porcelain") == ""
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    assert res["lineage"]["uncommitted_changes_included"] is False, res["lineage"]
    assert workspace.head(res["path"])["commit"] == run_git(str(proj), "rev-parse", "HEAD").strip()
    out = patch.apply(res["path"], [dict(PLAN, files=["app/requirements.txt"])], approved=True)
    changed = patch.diff(res["path"], out["base_commit"])["patch"]
    assert "requests==2.31.0" in changed and "other/big.txt" not in changed and "local-only" not in changed


def test_a_hook_environment_does_not_redirect_the_work_copy_to_the_hooks_repository(tmp_path):
    """AC: BSA-AC-1494"""
    other = _repo(tmp_path / "other", {"keep.txt": "1\n"})
    proj = tmp_path / "proj"
    _put(proj / "requirements.txt", REQ)
    before = _state(other)
    env = dict(os.environ, GIT_DIR=str(other / ".git"), GIT_WORK_TREE=str(other))
    code = ("import sys; sys.path.insert(0, sys.argv[1]); from bts_sbom_app import workspace;"
            "r = workspace.prepare(sys.argv[2], sys.argv[3]); print(r['ok'], r['lineage']['commit'])")
    p = subprocess.run([sys.executable, "-c", code, REPO_ROOT, str(proj), str(tmp_path / "work")], env=env, capture_output=True, text=True)
    assert p.returncode == 0 and p.stdout.startswith("True "), p.stderr
    assert _state(other) == before


@pytest.mark.parametrize("how", ["pointer", "alternates"])
def test_a_file_url_source_reads_no_git_data_outside_the_roots(how, tmp_path, monkeypatch):
    """AC: BSA-AC-1494"""
    victim = _repo(tmp_path / "elsewhere" / "victim", {"private.txt": "another project's source\n"})
    proj = tmp_path / "allowed" / "proj"
    if how == "pointer":
        _put(proj / ".git", "gitdir: %s\n" % (victim / ".git").as_posix())
    else:
        _repo(proj, {"requirements.txt": REQ})
        _put(proj / ".git" / "objects" / "info" / "alternates", (victim / ".git" / "objects").as_posix() + "\n")
    monkeypatch.setenv(workspace.ROOTS_ENV, str(tmp_path / "allowed"))
    res = workspace.prepare("file:///" + proj.as_posix().lstrip("/"), str(tmp_path / "work"))
    assert res["ok"] is False and "outside the declared roots" in res["error"], res
    if how == "alternates":
        local = workspace.prepare(str(proj), str(tmp_path / "work2"))
        assert local["ok"] and "outside the declared roots" in local["lineage"]["history"]


# ------------------------------------------------------------------ servers a repository names (AC-1497)
def test_a_cloned_repositorys_lfs_server_receives_nothing(tmp_path, monkeypatch):
    """AC: BSA-AC-1497"""
    if subprocess.run(["git", "lfs", "version"], capture_output=True).returncode != 0:
        pytest.skip("git-lfs is not installed")
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(self.path)
            self.send_response(404)
            self.end_headers()

        do_GET = do_POST

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        proj = tmp_path / "proj"
        _put(proj / ".gitattributes", "*.bin filter=lfs diff=lfs merge=lfs -text\n")
        _put(proj / ".lfsconfig", "[lfs]\n\turl = http://127.0.0.1:%d/internal-only\n" % server.server_address[1])
        _put(proj / "asset.bin", "version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize 12\n" % ("a" * 64))
        off = ["-c", "filter.lfs.clean=", "-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false"]
        run_git(str(proj), "init", "-q", "-b", "main")
        run_git(str(proj), *off, "add", "-A")
        run_git(str(proj), *off, "commit", "-q", "-m", "x")
        lfs = {"filter.lfs.smudge": "git-lfs smudge -- %f", "filter.lfs.process": "git-lfs filter-process", "filter.lfs.required": "true"}
        env = dict(workspace._GIT_ENV, GIT_CONFIG_COUNT=str(len(lfs)))       # git-lfs as installed, whatever this machine has
        for i, (key, value) in enumerate(lfs.items()):
            env["GIT_CONFIG_KEY_%d" % i], env["GIT_CONFIG_VALUE_%d" % i] = key, value
        monkeypatch.setattr(workspace, "_GIT_ENV", env)
        res = workspace.prepare("file:///" + proj.as_posix().lstrip("/"), str(tmp_path / "work"))
        assert res["ok"], res
        assert seen == []
        with open(os.path.join(res["path"], "asset.bin"), encoding="utf-8") as fh:
            assert fh.read().startswith("version https://git-lfs.github.com/spec/v1")
    finally:
        server.shutdown()
        server.server_close()


def test_the_core_clone_does_not_fetch_lfs_objects(tmp_path):
    """AC: BSA-AC-1497"""
    from bts_sbom import ossscan
    envs = []

    def runner(cmd, **kw):
        envs.append(kw["env"])
        os.makedirs(cmd[-1], exist_ok=True)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    ossscan._git_clone("https://github.com/o/r.git", str(tmp_path / "dest"), "", [], runner=runner, allow_private=True)
    assert envs[0]["GIT_LFS_SKIP_SMUDGE"] == "1"


# ------------------------------------------------------------------ git in a source folder as it is (AC-1495)
def test_git_run_in_a_source_folder_runs_nothing_the_repository_configures(tmp_path):
    """AC: BSA-AC-1495"""
    proj = _repo(tmp_path / "proj", {"a.txt": "one\n", "b.py": "x = 1\n"})
    _put(proj / ".gitattributes", "*.txt filter=x=y diff=evil\n*.py filter=evil\n")    # '=' in a name cannot be overridden with -c
    mark = str(tmp_path / "marks" / "included").replace("\\", "/")
    _put(proj / ".git" / "extra.cfg", '[filter "x=y"]\n\tclean = "touch %s; cat"\n\trequired = true\n' % mark)
    with open(str(proj / ".git" / "config"), "a", encoding="utf-8", newline="\n") as fh:
        fh.write("[include]\n\tpath = extra.cfg\n")
    _hostile_config(str(proj / ".git"), tmp_path / "marks")
    _put(proj / "a.txt", "two\n")
    _put(proj / "b.py", "x = 2\n")
    assert {"a.txt", "b.py"} <= set(sblo_cli._git_changed(str(proj)))
    assert provenance.file_provenance(str(proj), "a.txt")["commit_count"] == 1
    assert len(provenance.line_age_days(str(proj), "a.txt")) == 1
    assert os.listdir(tmp_path / "marks") == []


def test_a_partial_clone_fetches_nothing_and_runs_no_remote_command(tmp_path):
    """AC: BSA-AC-1494, BSA-AC-1495"""
    base = _repo(tmp_path / "base", {"requirements.txt": REQ})
    run_git(str(base), "config", "uploadpack.allowFilter", "true")
    run_git(str(base), "config", "uploadpack.allowAnySHA1InWant", "true")
    part = tmp_path / "partial"
    run_git(str(tmp_path), "-c", "protocol.file.allow=always", "clone", "-q", "--filter=blob:none", "--no-checkout",
            "file:///" + base.as_posix().lstrip("/"), str(part))
    _put(part / "requirements.txt", REQ)
    (tmp_path / "marks").mkdir()
    with open(str(part / ".git" / "config"), "a", encoding="utf-8", newline="\n") as fh:
        fh.write('[remote "origin"]\n\tuploadpack = "touch %s; git-upload-pack"\n' % (tmp_path / "marks" / "fetched").as_posix())
    provenance.line_age_days(str(part), "requirements.txt")             # blame needs the missing blob
    res = workspace.prepare(str(part), str(tmp_path / "work"))
    assert res["ok"] and res["lineage"]["history"] == "not read: git could not clone it", res
    assert res["lineage"]["commit"] == run_git(str(part), "rev-parse", "HEAD").strip()
    assert os.listdir(tmp_path / "marks") == []


def test_git_too_old_to_switch_off_an_oddly_named_filter_is_not_run(tmp_path, monkeypatch):
    """AC: BSA-AC-1495"""
    proj = _repo(tmp_path / "proj", {"a.txt": "one\n"})
    _put(proj / ".gitattributes", "*.txt filter=x=y\n")
    (tmp_path / "marks").mkdir()
    with open(str(proj / ".git" / "config"), "a", encoding="utf-8", newline="\n") as fh:
        fh.write('[filter "x=y"]\n\tclean = "touch %s; cat"\n' % (tmp_path / "marks" / "clean").as_posix())
    _put(proj / "a.txt", "two\n")
    monkeypatch.setattr(workspace, "_VERSION", (2, 30))                  # GIT_CONFIG_KEY_n arrived in 2.31
    assert workspace.git_as_it_is(str(proj)) is None
    assert sblo_cli._git_changed(str(proj)) == [] and provenance.file_provenance(str(proj), "a.txt")["commit_count"] == 0
    assert os.listdir(tmp_path / "marks") == []


def test_git_without_scoped_config_listing_switches_every_command_off(tmp_path, monkeypatch):
    """AC: BSA-AC-1495"""
    proj = _repo(tmp_path / "proj", {"a.txt": "one\n"})
    _hostile_config(str(proj / ".git"), tmp_path / "marks")
    real = workspace.run
    monkeypatch.setattr(workspace, "run", lambda cmd, **kw: (129, "", "unknown option") if "--show-scope" in cmd else real(cmd, **kw))
    command, _ = workspace.git_as_it_is(str(proj))
    assert {"filter.evil.clean=", "filter.evil.smudge=", "diff.evil.textconv=", "diff.external="} <= set(command)


def test_in_place_delivery_runs_no_filter_of_the_origin(tmp_path):
    """AC: BSA-AC-1495"""
    proj = _repo(tmp_path / "proj", {"requirements.txt": REQ})
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    base = workspace.head(res["path"])["commit"]
    out = patch.apply(res["path"], [dict(PLAN)], approved=True)
    _put(proj / ".gitattributes", "*.txt filter=evil\n")
    _hostile_config(str(proj / ".git"), tmp_path / "marks")
    got = deliver.deliver(res["path"], dict(out, base_commit=base), target="inplace", origin=str(proj), allow_origin_write=True)
    assert got["ok"], got
    assert "requests==2.31.0" in (proj / "requirements.txt").read_text(encoding="utf-8") and os.listdir(tmp_path / "marks") == []


# ------------------------------------------------------------------ what a push sends (AC-1498)
def _remote(tmp_path):
    bare = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(bare)], check=True)
    return bare


def test_a_push_sends_the_fix_and_none_of_the_uncommitted_work(tmp_path):
    """AC: BSA-AC-1498"""
    bare = _remote(tmp_path)
    proj = _repo(tmp_path / "proj", {"requirements.txt": REQ, "dev/requirements.txt": "flask==0.12\n"})
    run_git(str(proj), "push", "-q", bare.as_uri(), "main")
    _put(proj / "local-notes.txt", "not ready to share\n")                 # uncommitted, untracked, not ignored
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    first = patch.apply(res["path"], [dict(PLAN)], approved=True)
    second = dict(PLAN, component="flask", current_version="0.12", safe_version="1.0", files=["dev/requirements.txt"])
    out = patch.apply(res["path"], [second], approved=True)                 # a second round on the same branch
    assert first["status"] == out["status"] == "applied"
    got = deliver.deliver(res["path"], out, target="github", remote_url=bare.as_uri(), allow_push=True)
    assert got["ok"], got
    files = run_git(str(bare), "ls-tree", "-r", "--name-only", got["branch"]).split()
    assert files == ["dev/requirements.txt", "requirements.txt"]
    assert len(run_git(str(bare), "rev-list", "main.." + got["branch"]).split()) == 1
    assert run_git(str(bare), "show", got["branch"] + ":requirements.txt") == "requests==2.31.0\n"
    assert run_git(str(bare), "show", got["branch"] + ":dev/requirements.txt") == "flask==1.0\n"


def test_a_push_is_refused_when_uncommitted_work_touches_the_fixed_lines(tmp_path):
    """AC: BSA-AC-1498"""
    bare = _remote(tmp_path)
    proj = _repo(tmp_path / "proj", {"requirements.txt": REQ})
    _put(proj / "requirements.txt", REQ + "flask==0.12\n")                  # an uncommitted line next to the fixed one
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    out = patch.apply(res["path"], [dict(PLAN)], approved=True)
    got = deliver.deliver(res["path"], out, target="github", remote_url=bare.as_uri(), allow_push=True)
    assert not got["ok"] and "commit them first" in got["error"], got
    assert run_git(str(bare), "for-each-ref") == ""


def test_a_push_from_a_folder_without_history_is_refused(tmp_path):
    """AC: BSA-AC-1498"""
    bare = _remote(tmp_path)
    proj = tmp_path / "plain"
    _put(proj / "requirements.txt", REQ)
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    out = patch.apply(res["path"], [dict(PLAN)], approved=True)
    got = deliver.deliver(res["path"], out, target="github", remote_url=bare.as_uri(), allow_push=True)
    assert not got["ok"] and "whole folder" in got["error"], got
    assert run_git(str(bare), "count-objects").split()[0] == "0"


# ------------------------------------------------------------------ credentials in a remote URL (AC-1496)
def test_a_token_in_the_sources_remote_url_is_published_nowhere(tmp_path):
    """AC: BSA-AC-1496"""
    proj = _repo(tmp_path / "proj", {"requirements.txt": REQ})
    run_git(str(proj), "remote", "add", "origin", "https://x-access-token:ghs_SECRET0123@github.com/o/r.git")
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    assert res["lineage"]["remote"] == "https://github.com/o/r.git"
    doc = sbom.cyclonedx("p", [], [], lineage=res["lineage"])
    assert "ghs_SECRET" not in json.dumps(doc) and "ghs_SECRET" not in json.dumps(res)
    with open(os.path.join(res["path"], ".git", "config"), encoding="utf-8") as fh:
        assert "ghs_SECRET" not in fh.read()


# ------------------------------------------------------------------ what the work copy's own status cannot see (AC-1499)
def _superproject(tmp_path, nested=False):
    """app (requirements.txt: flask) with the submodule lib (requirements.txt: requests), which may hold the submodule deep."""
    lib = _repo(tmp_path / "lib", {"requirements.txt": REQ, "sub.txt": "1\n"})
    if nested:
        deep = _repo(tmp_path / "deep", {"deep.txt": "1\n"})
        run_git(str(lib), "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(deep), "deep")
        run_git(str(lib), "commit", "-q", "-m", "add deep")
    app = _repo(tmp_path / "app", {"main.py": "x = 1\n", "requirements.txt": "flask==0.12\n"})
    run_git(str(app), "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(lib), "lib")
    run_git(str(app), "commit", "-q", "-m", "add lib")
    run_git(str(app), "-c", "protocol.file.allow=always", "submodule", "update", "-q", "--init", "--recursive")
    return app


@pytest.mark.parametrize("change", ["none", "commit", "edit", "untracked", "nested"])
def test_a_submodule_that_differs_from_the_recorded_commit_counts_as_uncommitted(change, tmp_path):
    """AC: BSA-AC-1499"""
    app = _superproject(tmp_path, nested=change == "nested")
    if change in ("commit", "edit"):
        _put(app / "lib" / "requirements.txt", "django==2.2.0\n")
    if change == "commit":
        run_git(str(app / "lib"), "commit", "-q", "-am", "bump")
    elif change == "untracked":
        _put(app / "lib" / "more.txt", "django==2.2.0\n")
    elif change == "nested":
        _put(app / "lib" / "deep" / "deep.txt", "2\n")
    res = workspace.prepare(str(app), str(tmp_path / "work"))
    assert res["lineage"]["uncommitted_changes_included"] is (change != "none"), res["lineage"]
    assert "submodules" not in res["lineage"] and "staged_changes" not in res["lineage"]
    assert res["lineage"]["commit"] == run_git(str(app), "rev-parse", "HEAD").strip()


def test_a_submodules_own_config_runs_nothing_and_no_index_of_the_source_is_rewritten(tmp_path):
    """AC: BSA-AC-1499"""
    app = _superproject(tmp_path)
    modules = app / ".git" / "modules" / "lib"
    _put(app / "lib" / ".gitattributes", "*.txt filter=evil\n")
    _hostile_config(str(modules), tmp_path / "marks")
    for stale in (app / "lib" / "sub.txt", app / "main.py"):       # an ordinary status re-reads these and rewrites the index
        os.utime(str(stale), (1, 1))
    before = (modules / "index").read_bytes(), (app / ".git" / "index").read_bytes()
    res = workspace.prepare(str(app), str(tmp_path / "work"))
    assert res["ok"] and res["lineage"]["uncommitted_changes_included"] is True, res
    assert os.listdir(tmp_path / "marks") == []
    assert ((modules / "index").read_bytes(), (app / ".git" / "index").read_bytes()) == before


def test_a_submodule_that_cannot_be_compared_leaves_the_lineage_unknown(tmp_path):
    """AC: BSA-AC-1499"""
    app = _superproject(tmp_path)
    os.remove(str(app / "lib" / ".git"))                           # files, and no repository to compare them with
    lin = workspace.prepare(str(app), str(tmp_path / "work"))["lineage"]
    assert lin["uncommitted_changes_included"] is None and lin["submodules"] == "not compared with the recorded commit"
    names = {p["name"] for p in sbom.cyclonedx("p", [], [], lineage=lin)["metadata"]["properties"]}
    assert "bts-sbom:lineage:submodules" in names and "bts-sbom:lineage:uncommitted_changes_included" not in names


def test_a_repository_with_no_commit_yet_has_no_submodule_to_compare(tmp_path):
    """AC: BSA-AC-1499"""
    proj = tmp_path / "fresh"
    _put(proj / "requirements.txt", REQ)
    run_git(str(proj), "init", "-q", "-b", "main")
    lin = workspace.prepare(str(proj), str(tmp_path / "work"))["lineage"]
    assert lin["uncommitted_changes_included"] is True and "submodules" not in lin and "staged_changes" not in lin


def test_changes_that_are_only_staged_are_named_as_not_analysed(tmp_path):
    """AC: BSA-AC-1499"""
    proj = _repo(tmp_path / "proj", {"requirements.txt": REQ, "secret.env": "A=1\n"})
    run_git(str(proj), "rm", "--cached", "-q", "secret.env")        # the file stays on disk
    lin = workspace.prepare(str(proj), str(tmp_path / "work"))["lineage"]
    assert lin["uncommitted_changes_included"] is False
    assert lin["staged_changes"] == "not analysed: only the index differs from the commit"


def test_untracked_files_count_even_when_the_operators_git_hides_them(tmp_path, monkeypatch):
    """AC: BSA-AC-1499"""
    proj = _repo(tmp_path / "proj", {"requirements.txt": REQ})
    _put(proj / "new-requirements.txt", "django==2.2.0\n")
    monkeypatch.setattr(workspace, "_GIT_ENV", dict(workspace._GIT_ENV, GIT_CONFIG_COUNT="1",
                                                   GIT_CONFIG_KEY_0="status.showUntrackedFiles", GIT_CONFIG_VALUE_0="no"))
    assert workspace.prepare(str(proj), str(tmp_path / "work"))["lineage"]["uncommitted_changes_included"] is True


# ------------------------------------------------------------------ "applied" means committed (AC-1500)
def test_a_fix_that_cannot_be_committed_is_blocked_and_the_others_are_still_delivered(tmp_path):
    """AC: BSA-AC-1500"""
    app = _superproject(tmp_path)
    _put(app / ".gitignore", "local-requirements.txt\n")
    _put(app / "tools" / "requirements.txt", "jinja2==2.10\n")
    run_git(str(app), "add", ".gitignore", "tools")
    run_git(str(app), "commit", "-q", "-m", "ignore")
    _put(app / "local-requirements.txt", "django==2.2.0\n")
    run_git(str(app), "update-index", "--assume-unchanged", "tools/requirements.txt")
    _put(app / "tools" / "requirements.txt", "jinja2==2.10\n--index-url https://kept-local.invalid/simple\n")
    res = workspace.prepare(str(app), str(tmp_path / "work"))
    plans = [dict(PLAN, component="flask", current_version="0.12", safe_version="1.0"),
             dict(PLAN, files=["lib/requirements.txt"]),
             dict(PLAN, component="django", current_version="2.2.0", safe_version="4.2.1", files=["local-requirements.txt"]),
             dict(PLAN, component="jinja2", current_version="2.10", safe_version="3.1.4", files=["tools/requirements.txt"])]
    out = patch.apply(res["path"], plans, approved=True)
    assert [r["status"] for r in out["results"]] == ["applied", "blocked", "blocked", "blocked"], out["results"]
    assert "submodule lib" in out["results"][1]["detail"] and "ignored by git" in out["results"][2]["detail"]
    assert "hidden from git" in out["results"][3]["detail"] and "kept-local" not in patch.diff(res["path"], out["base_commit"])["patch"]
    assert out["changed_files"] == ["requirements.txt"] and out["commit"]
    assert "+flask==1.0" in patch.diff(res["path"], out["base_commit"])["patch"]
    for rel, text in (("lib/requirements.txt", REQ), ("local-requirements.txt", "django==2.2.0\n")):
        with open(os.path.join(res["path"], rel), encoding="utf-8") as fh:
            assert fh.read() == text, rel


def test_a_fix_that_git_does_not_commit_is_never_reported_as_applied(tmp_path, monkeypatch):
    """AC: BSA-AC-1500"""
    app = _superproject(tmp_path)
    res = workspace.prepare(str(app), str(tmp_path / "work"))
    monkeypatch.setattr(patch, "_cannot_commit", lambda *a: "")     # a reason nobody foresaw: git itself refuses the file
    out = patch.apply(res["path"], [dict(PLAN, files=["lib/requirements.txt"])], approved=True)
    assert [r["status"] for r in out["results"]] == ["blocked"] and "left unchanged" in out["results"][0]["detail"]
    assert out["status"] == "nothing_applied" and out["changed_files"] == [] and out["commit"] is None
    with open(os.path.join(res["path"], "lib", "requirements.txt"), encoding="utf-8") as fh:
        assert fh.read() == REQ


def test_every_file_that_carries_the_version_is_fixed_or_named(tmp_path):
    """AC: BSA-AC-1503"""
    app = _superproject(tmp_path)                                   # lib (a submodule) pins requests too
    for rel in ("requirements.txt", "dev/requirements.txt"):
        _put(app / rel, REQ)
    run_git(str(app), "add", "requirements.txt", "dev")
    run_git(str(app), "commit", "-q", "-m", "pin")
    res = workspace.prepare(str(app), str(tmp_path / "work"))
    plan = dict(PLAN, files=["requirements.txt", "dev/requirements.txt", "lib/requirements.txt", "setup.py"])
    out = patch.apply(res["path"], [plan], approved=True)
    assert [(r["status"], r["file"]) for r in out["results"]] == [
        ("applied", "requirements.txt"), ("manual", "setup.py"), ("blocked", "lib/requirements.txt")], out["results"]
    assert out["results"][0]["files"] == ["requirements.txt", "dev/requirements.txt"]
    assert out["changed_files"] == ["dev/requirements.txt", "requirements.txt"]
    assert patch.diff(res["path"], out["base_commit"])["patch"].count("+requests==2.31.0") == 2
    assert deliver.deliver(res["path"], out, target="folder", dest=str(tmp_path / "out"))["ok"]
    report = (tmp_path / "out" / "PATCH_REPORT.md").read_text(encoding="utf-8")
    assert "| applied | requirements.txt, dev/requirements.txt |" in report
    assert "| manual | setup.py: edit the dependency declaration of requests" in report
    assert "| blocked | lib/requirements.txt is inside the git submodule lib" in report


def test_a_component_fixed_in_one_manifest_only_is_not_counted_or_reported_as_done(make_repo, world):
    """AC: BSA-AC-1503"""
    repo = make_repo({".gitignore": "dev/\n", "requirements.txt": REQ + "flask==1.0.1\n", "dev/requirements.txt": REQ})
    ana = engine.analyze(repo, scanner=FakeScanner())
    plans = remediate.plan(ana["components"], ana["vulns"])
    remediate.verify(plans)
    rec = {"components": ana["components"], "vulns": ana["vulns"], "plans": plans}
    out = pipeline._patch_loop(rec, repo, approved=True, token=None, rounds=2, offline=True, scanner=FakeScanner(), verify_rounds=1,
                               compat_mode="off")
    assert [(r["status"], r["file"]) for r in out["rounds"][0]["results"]] == [
        ("applied", "requirements.txt"), ("blocked", "dev/requirements.txt")]
    assert out["status"] == "applied" and out["estimated_fixed_by_plan"] == 0 and out["after"]["vulns_estimated"] == len(rec["vulns"])
    assert "dev/requirements.txt is ignored by git" in out["note"]
    upstream = out["impact"]["upstream"]
    assert upstream["counts"]["blocked"] == 1 and any("1 of them applied in other files" in e for e in upstream["evidence"]), upstream


def test_a_file_left_unchanged_in_a_later_round_is_named_too(make_repo, world):
    """AC: BSA-AC-1503"""
    repo = make_repo({"requirements.txt": "flask==0.12\n", "extra/requirements.txt": "pyyaml==3.12 ,<4.0\n"})
    ana = engine.analyze(repo, scanner=FakeScanner())
    plans = remediate.plan(ana["components"], ana["vulns"])
    remediate.verify(plans)
    rec = {"components": ana["components"], "vulns": ana["vulns"], "plans": [p for p in plans if p["component"] == "flask"]}
    out = pipeline._patch_loop(rec, repo, approved=True, token=None, rounds=2, offline=True, scanner=FakeScanner(), verify_rounds=1,
                               compat_mode="off")
    assert [r["blocked"] for r in out["rounds"]] == [0, 1] and out["status"] == "applied"
    assert "extra/requirements.txt" in out["note"], out.get("note")


def test_a_later_round_that_fixes_what_an_earlier_one_could_not_leaves_no_note(make_repo, world):
    """AC: BSA-AC-1503"""
    repo = make_repo({"requirements.txt": "flask==0.12\n", "extra/requirements.txt": "pyyaml==3.12 ,<5.5\n"})
    ana = engine.analyze(repo, scanner=FakeScanner())
    plans = remediate.plan(ana["components"], ana["vulns"])
    remediate.verify(plans)
    plans = [dict(p, safe_version="6.0") if p["component"] == "pyyaml" else p for p in plans]     # over the bound: blocked
    rec = {"components": ana["components"], "vulns": ana["vulns"], "plans": plans}
    out = pipeline._patch_loop(rec, repo, approved=True, token=None, rounds=2, offline=True, scanner=FakeScanner(), verify_rounds=1,
                               compat_mode="off")
    assert [(r["applied"], r["blocked"]) for r in out["rounds"]] == [(1, 1), (1, 0)] and out["status"] == "applied"
    assert "left unchanged" not in out.get("note", ""), out["note"]


def test_a_file_stuck_through_two_version_hops_is_still_counted_as_blocked(make_repo, world, monkeypatch):
    """AC: BSA-AC-1503"""
    repo = make_repo({"requirements.txt": "flask==0.12\npyyaml==6.0\nrequests==2.19.1\n",
                      "extra/requirements.txt": "flask==0.12 ,<0.13\n"})
    ana = engine.analyze(repo, scanner=FakeScanner())
    plans = remediate.plan(ana["components"], ana["vulns"])
    remediate.verify(plans)
    first = [dict(p, safe_version="1.0") if p["component"] == "flask" else p for p in plans]            # a hop on the way
    second = [dict(p, current_version="1.0", safe_version="1.0.1") for p in first if p["component"] == "flask"]
    monkeypatch.setattr(pipeline.remediate, "plan", lambda components, vulns: second)
    rec = {"components": ana["components"], "vulns": ana["vulns"], "plans": first}
    out = pipeline._patch_loop(rec, repo, approved=True, token=None, rounds=2, offline=True, scanner=FakeScanner(), verify_rounds=1,
                               compat_mode="off")
    assert [(r["applied"], r["blocked"]) for r in out["rounds"]] == [(2, 1), (1, 1)], out["rounds"]
    upstream = out["impact"]["upstream"]
    assert upstream["counts"]["blocked"] == 1 and any("1 of them applied in other files" in e for e in upstream["evidence"]), upstream


def test_a_declaration_of_the_component_that_still_has_no_new_version_is_named(make_repo):
    """AC: BSA-AC-1503"""
    dep = "<dependency><groupId>org.ex</groupId><artifactId>lib</artifactId>%s</dependency>"
    repo = make_repo({"pom.xml": "<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>a</artifactId>"
                                 "<version>1</version><dependencies>%s%s</dependencies></project>\n"
                                 % (dep % "<version>1.2.3</version>", dep % "<type>test-jar</type><classifier>tests</classifier>")})
    plan = dict(PLAN, ecosystem="maven", component="org.ex:lib", current_version="1.2.3", safe_version="1.5.0", files=["pom.xml"])
    out = patch.apply(repo, [plan], approved=True)
    assert [(r["status"], r["file"]) for r in out["results"]] == [("applied", "pom.xml"), ("manual", "pom.xml")], out["results"]
    assert "another declaration of org.ex:lib has no version" in out["results"][1]["detail"]


def _loop(repo, plans, ana, scanner=None):
    rec = {"components": ana["components"], "vulns": ana["vulns"], "plans": plans}
    return pipeline._patch_loop(rec, repo, approved=True, token=None, rounds=2, offline=True, scanner=scanner or FakeScanner(),
                                verify_rounds=1, compat_mode="off")


def _planned(repo):
    ana = engine.analyze(repo, scanner=FakeScanner())
    plans = remediate.plan(ana["components"], ana["vulns"])
    remediate.verify(plans)
    return ana, {p["current_version"]: p for p in plans}


@pytest.mark.parametrize("blocked_first", [False, True])
def test_a_blocked_version_is_not_counted_fixed_because_another_version_was_applied(blocked_first, make_repo, world):
    """AC: BSA-AC-1504"""
    repo = make_repo({"requirements.txt": "flask==0.12\n", "legacy/requirements.txt": "flask==1.0 ,<1.0.1\n"})
    ana, by = _planned(repo)
    plans = [dict(by["0.12"], safe_version="1.0"), by["1.0"]]          # 0.12 goes to the very version the other file pins
    out = _loop(repo, plans[::-1] if blocked_first else plans, ana)
    assert "legacy/requirements.txt" in out.get("note", ""), out.get("note")
    assert out["estimated_fixed_by_plan"] == 1 and out["after"]["vulns_estimated"] == 1 == out["after"]["vulns_rescan"]
    assert out["impact"]["upstream"]["counts"]["blocked"] == 1, out["impact"]["upstream"]


def test_a_bound_reached_in_a_later_round_stays_open_whatever_version_is_read_back(make_repo, world):
    """AC: BSA-AC-1504"""
    repo = make_repo({"requirements.txt": "requests==2.19.1 ,<2.25.0\n"})
    ana, by = _planned(repo)
    out = _loop(repo, [dict(by["2.19.1"], safe_version="2.20.0")], ana)     # round 2 reads "2.20.0,<2.25.0" back
    assert [(r["applied"], r["blocked"]) for r in out["rounds"]] == [(1, 0), (0, 1)], out["rounds"]
    assert "requirements.txt" in out["note"] and out["estimated_fixed_by_plan"] == 0
    assert out["impact"]["upstream"]["counts"]["blocked"] == 1, out["impact"]["upstream"]


def test_an_old_version_the_rescan_still_finds_in_an_edited_file_is_not_counted_fixed(tmp_path, make_repo, world):
    """AC: BSA-AC-1504"""
    _put(tmp_path / "old" / "requirements.txt", REQ)
    old = FakeScanner().scan(str(tmp_path / "old"))["results"][0]["packages"]

    class SecondDeclaration(FakeScanner):                 # a declaration no edit reaches, as a BOM-managed one in a POM
        def scan(self, path, **kw):
            res = super().scan(path, **kw)
            res["results"][0]["packages"] += [dict(p) for p in old]
            return res

    repo = make_repo({"requirements.txt": REQ})
    ana, by = _planned(repo)
    out = _loop(repo, [by["2.19.1"]], ana, scanner=SecondDeclaration())
    assert out["rounds"][0]["applied"] == 1 and out["estimated_fixed_by_plan"] == 0
    assert out["after"]["vulns_estimated"] == len(ana["vulns"])


def test_a_lockfile_not_yet_regenerated_is_not_reported_as_left_in_a_later_round(tmp_path, make_repo, world):
    """AC: BSA-AC-1504"""
    _put(tmp_path / "old" / "requirements.txt", REQ)
    old = FakeScanner().scan(str(tmp_path / "old"))["results"][0]["packages"]

    class Lockfile(FakeScanner):                 # a lockfile the patch does not rewrite: its manifest is edited instead
        def scan(self, path, **kw):
            res = super().scan(path, **kw)
            res["results"].append({"source": {"path": os.path.join(path, "package-lock.json"), "type": "lockfile"},
                                   "packages": [dict(p) for p in old]})
            return res

    repo = make_repo({"requirements.txt": "flask==0.12\n", "package-lock.json": "{}\n",
                      "package.json": '{"dependencies": {"requests": "2.19.1"}}\n'})
    ana = engine.analyze(repo, scanner=Lockfile())
    plans = remediate.plan(ana["components"], ana["vulns"])
    remediate.verify(plans)
    out = _loop(repo, plans, ana, scanner=Lockfile())
    assert [(r["applied"], r["manual"]) for r in out["rounds"]] == [(2, 0), (0, 1)], out["rounds"]
    assert out["commit"] and run_git(repo, "show", "HEAD:package.json") == '{"dependencies": {"requests": "2.31.0"}}\n'
    assert "left unchanged" not in out.get("note", ""), out["note"]
    assert out["estimated_fixed_by_plan"] == len(ana["vulns"]) and out["after"]["vulns_estimated"] == 0


@pytest.mark.parametrize("name,text", [
    ("package.json", '{"dependencies": {"requests": "2.31.0"}}\n'),
    ("composer.json", '{"require": {"requests": "^2.31.0"}}\n'),
    ("Gemfile", 'gem "requests", "2.31.0"\n'),
    ("Cargo.toml", '[dependencies]\nrequests = "2.31.0"\n'),
    ("package.json", '{"overrides": {"requests": "2.31.0"}}\n')])
def test_a_manifest_that_already_declares_the_safe_version_is_not_reported_as_applied(name, text, make_repo):
    """AC: BSA-AC-1500"""
    repo = make_repo({name: text})
    out = patch.apply(repo, [dict(PLAN, files=[name])], approved=True)
    assert [(r["status"], r["file"]) for r in out["results"]] == [("manual", "")], out["results"]
    assert "already declares requests 2.31.0" in out["results"][0]["detail"] and out["status"] == "nothing_applied"
    assert out["changed_files"] == [] and out["results"][0]["manual_command"].split()[0] in ("npm", "composer", "bundle", "cargo")
    with open(os.path.join(repo, name), encoding="utf-8", newline="") as fh:
        assert fh.read().replace("\r\n", "\n") == text


def test_two_versions_behind_one_manifest_are_each_judged_by_their_own_row(tmp_path, make_repo, world):
    """AC: BSA-AC-1504"""
    _put(tmp_path / "old" / "requirements.txt", REQ + "requests==2.25.0\n")
    both = FakeScanner().scan(str(tmp_path / "old"))["results"][0]["packages"]

    class Lockfile(FakeScanner):                        # two versions in a lockfile, one direct dependency in package.json
        def scan(self, path, **kw):
            res = super().scan(path, **kw)
            res["results"].append({"source": {"path": os.path.join(path, "package-lock.json"), "type": "lockfile"},
                                   "packages": [dict(p) for p in both]})
            return res

    repo = make_repo({"package-lock.json": "{}\n", "package.json": '{"dependencies": {"requests": "2.19.1"}}\n'})
    ana = engine.analyze(repo, scanner=Lockfile())
    plans = remediate.plan(ana["components"], ana["vulns"])
    remediate.verify(plans)
    out = _loop(repo, sorted(plans, key=lambda p: p["current_version"]), ana, scanner=Lockfile())
    assert [(r["status"], r["from"]) for r in out["rounds"][0]["results"]] == [("applied", "2.19.1"), ("manual", "2.25.0")]
    assert "package.json" in out["note"] and out["estimated_fixed_by_plan"] == 2 and out["after"]["vulns_estimated"] == 1


_V1, _V2 = ("pypi", "x", "1.0"), ("pypi", "x", "2.0")


def _row(status, version, *files):
    row = {"ecosystem": "PyPI", "component": "x", "from": version, "status": status, "file": files[0] if files else ""}
    return dict(row, files=list(files)) if status == "applied" else row


def test_an_edit_of_a_round_never_clears_what_the_same_round_left():
    """AC: BSA-AC-1504"""
    pending, done = {}, {(_V1, "a.txt")}
    rows = [_row("blocked", "1.5", "a.txt"), _row("applied", "1.4", "a.txt")]
    pipeline._track(rows, False, {_V1: {"a.txt"}}, {}, pending, done, set())
    assert list(pending) == [(_V1, "a.txt")]


def test_a_later_edit_of_a_shared_file_does_not_claim_a_version_that_was_never_worked_on():
    """AC: BSA-AC-1504"""
    pending, done = {}, {(_V1, "shared.txt")}                       # 2.0 was held: neither edited nor left
    pipeline._track([_row("applied", "1.5", "shared.txt")], False, {_V1: {"shared.txt"}, _V2: {"shared.txt"}}, {}, pending, done, set())
    assert done == {(_V1, "shared.txt")}


def test_a_later_block_in_a_file_no_plan_named_counts_against_every_version_of_the_component():
    """AC: BSA-AC-1504"""
    pending, done = {}, {(_V1, "a.txt"), (_V2, "b.txt")}
    pipeline._track([_row("blocked", "3.0", "new.txt")], False, {_V1: {"a.txt"}, _V2: {"b.txt"}}, {}, pending, done, set())
    assert sorted(pending) == [(_V1, "new.txt"), (_V2, "new.txt")]


def test_a_later_edit_clears_a_file_left_for_a_component_no_plan_was_approved_for():
    """AC: BSA-AC-1504"""
    pending, done = {}, set()
    pipeline._track([_row("blocked", "1.5", "a.txt")], False, {}, {}, pending, done, set())
    assert list(pending) == [(("pypi", "x", "1.5"), "a.txt")]
    pipeline._track([_row("applied", "1.5", "a.txt")], False, {}, {}, pending, done, set())
    assert pending == {}


def test_a_delivery_after_two_rounds_carries_every_rounds_fix_under_the_approved_digest(tmp_path, make_repo, world, monkeypatch):
    """AC: BSA-AC-1505"""
    repo = make_repo({"requirements.txt": "pyyaml==3.12\n", "svc/requirements.txt": "requests==2.19.1\n"})
    real, calls = pipeline.remediate.plan, []

    def plan(components, vulns):                          # the first plan stops short: a second round goes on from it
        calls.append(1)
        return [dict(p, safe_version="2.20.0") if len(calls) == 1 and p["component"] == "requests" else p
                for p in real(components, vulns)]

    monkeypatch.setattr(pipeline.remediate, "plan", plan)
    rec = pipeline.run_project(repo, work_root=str(tmp_path / "work"), patch=True, approved=True, offline=True, use_llm=False,
                               scanner=FakeScanner(), run_arch=False, run_proposals=False, compat_mode="off",
                               cache_dir=str(tmp_path / "cache"), deliver_target="folder", deliver_kw={"dest": str(tmp_path / "out")})
    out = rec["patch"]
    assert [r["applied"] for r in out["rounds"]] == [2, 1] and out["delivery"]["ok"], (out["rounds"], out.get("delivery"))
    fix = (tmp_path / "out" / "fix.patch").read_text(encoding="utf-8")
    assert "+pyyaml==5.4" in fix and "-requests==2.19.1" in fix and "+requests==2.31.0" in fix
    assert (tmp_path / "out" / "files" / "requirements.txt").read_text(encoding="utf-8") == "pyyaml==5.4\n"
    report = (tmp_path / "out" / "PATCH_REPORT.md").read_text(encoding="utf-8")
    assert "approval digest: `%s`" % out["digest"] in report
    assert out["digest"] == patch.approval_digest(rec["plans"])
    for row in ("| pyyaml | 3.12 | 5.4 | applied |", "| requests | 2.19.1 | 2.20.0 | applied |",
                "| requests | 2.20.0 | 2.31.0 | applied |"):
        assert row in report, report


def test_the_delivered_report_names_what_a_later_round_left(tmp_path, make_repo, world):
    """AC: BSA-AC-1505"""
    repo = make_repo({"requirements.txt": "flask==0.12\n", "extra/requirements.txt": "pyyaml==3.12 ,<4.0\n"})
    ana = engine.analyze(repo, scanner=FakeScanner())
    plans = remediate.plan(ana["components"], ana["vulns"])
    remediate.verify(plans)
    out = _loop(repo, [p for p in plans if p["component"] == "flask"], ana)
    assert deliver.deliver(repo, pipeline._delivered(out), target="folder", dest=str(tmp_path / "out"))["ok"]
    report = (tmp_path / "out" / "PATCH_REPORT.md").read_text(encoding="utf-8")
    assert "- note: 1 upgrade(s) or file(s) were left unchanged (extra/requirements.txt" in report
    assert "| pyyaml | 3.12 |" in report and "| flask | 0.12 |" in report


def test_the_delivered_report_names_what_the_compatibility_gate_held(tmp_path, make_repo, world, monkeypatch):
    """AC: BSA-AC-1505"""
    repo = make_repo({"requirements.txt": "flask==0.12\npyyaml==3.12\n"})
    ana, by = _planned(repo)
    monkeypatch.setattr(pipeline._CompatState, "gate", lambda self, plans, components: {"pypi|pyyaml|3.12": "breaking"})
    out = _loop(repo, [by["0.12"], by["3.12"]], ana)
    assert deliver.deliver(repo, pipeline._delivered(out), target="folder", dest=str(tmp_path / "out"))["ok"]
    report = (tmp_path / "out" / "PATCH_REPORT.md").read_text(encoding="utf-8")
    assert "| pyyaml | 3.12 | %s | held |" % by["3.12"]["safe_version"] in report, report


def test_an_edit_next_to_a_declaration_that_could_not_be_checked_is_not_counted_fixed(make_repo, world):
    """AC: BSA-AC-1504"""
    dep = "<dependency><groupId>org.ex</groupId><artifactId>lib</artifactId>%s</dependency>"
    bom = ("<dependencyManagement><dependencies><dependency><groupId>org.ex</groupId><artifactId>bom</artifactId><version>1.0"
           "</version><type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement>")
    repo = make_repo({"pom.xml": "<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>a</artifactId>"
                                 "<version>1</version>%s<dependencies>%s%s</dependencies></project>\n"
                                 % (bom, dep % "<version>1.2.3</version>", dep % "<type>test-jar</type><classifier>tests</classifier>")})
    plan = dict(PLAN, ecosystem="maven", component="org.ex:lib", current_version="1.2.3", safe_version="1.5.0", files=["pom.xml"],
                verification={"clean": True})
    vuln = {"id": "GHSA-ex", "package": "org.ex:lib", "version": "1.2.3", "ecosystem": "maven", "fixed_version": "1.5.0",
            "files": ["pom.xml"], "severity": "HIGH"}
    out = _loop(repo, [plan], {"components": [], "vulns": [vuln]})
    assert out["rounds"][0]["applied"] == 1 and out["estimated_fixed_by_plan"] == 0 and out["after"]["vulns_estimated"] == 1
    assert "not checked, so not counted as fixed: pom.xml also declares org.ex:lib" in out["note"]


def _repo_bytes(path, files):
    for rel, data in files.items():
        (path / rel).parent.mkdir(parents=True, exist_ok=True)
        (path / rel).write_bytes(data)
    run_git(str(path), "init", "-q")
    for args in (("config", "user.email", "t@t"), ("config", "user.name", "t"), ("config", "core.autocrlf", "false"),
                 ("add", "-A"), ("commit", "-qm", "base")):
        run_git(str(path), *args)
    return path


@pytest.mark.parametrize("target", ["inplace", "folder"])
def test_a_fix_of_windows_line_endings_and_past_80_thousand_characters_is_delivered_whole(target, tmp_path):
    """AC: BSA-AC-1506"""
    files = {"svc%02d/requirements.txt" % i: b"# " + b"x" * 1500 + b"\r\nrequests==2.19.1\r\n# " + b"y" * 1500 + b"\r\n"
             for i in range(32)}
    origin = _repo_bytes(tmp_path / "app", files)
    res = workspace.prepare(str(origin), str(tmp_path / "work"))
    out = patch.apply(res["path"], [dict(PLAN, files=sorted(files))], approved=True)
    d = deliver.deliver(res["path"], out, target=target, dest=str(tmp_path / "out"), origin=str(origin), allow_origin_write=True)
    assert d["ok"], d
    if target == "folder":
        text = (tmp_path / "out" / "fix.patch").read_bytes()
        assert len(text) > 80000 and text.count(b"diff --git") == len(files)
        run_git(str(origin), "apply", str(tmp_path / "out" / "fix.patch"))
    for rel, data in files.items():
        assert (origin / rel).read_bytes() == data.replace(b"2.19.1", b"2.31.0"), rel


def test_a_manifest_that_is_not_utf8_is_left_as_it_is_and_the_others_are_fixed(tmp_path):
    """AC: BSA-AC-1506"""
    files = {"requirements.txt": b"# mise \xe0 jour\nrequests==2.19.1\n", "svc/requirements.txt": b"requests==2.19.1\n"}
    repo = _repo_bytes(tmp_path / "app", files)
    out = patch.apply(str(repo), [dict(PLAN, files=sorted(files))], approved=True)
    assert [(r["status"], r["file"]) for r in out["results"]] == [("applied", "svc/requirements.txt"), ("manual", "requirements.txt")]
    assert (repo / "requirements.txt").read_bytes() == files["requirements.txt"]


@pytest.mark.parametrize("name,text,new", [
    ("requirements.txt", "requests==2.19.1\n", "requests==2.31.0\n"),
    ("package.json", '{"dependencies": {"requests": "2.19.1"}}\n', '{"dependencies": {"requests": "2.31.0"}}\n')])
def test_a_manifest_with_a_byte_order_mark_is_fixed_and_keeps_it(name, text, new, tmp_path):
    """AC: BSA-AC-1506"""
    repo = _repo_bytes(tmp_path / "app", {name: b"\xef\xbb\xbf" + text.encode()})
    out = patch.apply(str(repo), [dict(PLAN, files=[name])], approved=True)
    assert [r["status"] for r in out["results"]] == ["applied"], out["results"]
    assert (repo / name).read_bytes() == b"\xef\xbb\xbf" + new.encode()


@pytest.mark.parametrize("name,text", [
    ("Cargo.lock", '[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'),
    ("poetry.lock", '[[package]]\nname = "requests"\nversion = "2.19.1"\n')])
def test_a_toml_lockfile_with_a_byte_order_mark_is_not_called_corrupt(name, text, tmp_path):
    """AC: BSA-AC-1506"""
    pytest.importorskip("tomllib")                               # Python 3.11+; before that no TOML lockfile is read at all
    (tmp_path / name).write_bytes(b"\xef\xbb\xbf" + text.encode())
    res = engine.analyze(str(tmp_path), offline=True)
    assert len(res["components"]) == 1 and res["data_status"] != "parse_failed", (res["data_status"], res["notes"])


def test_a_requirement_line_that_differs_only_in_spacing_is_not_updated():
    """AC: BSA-AC-1500"""
    text = "requests == 2.31.0 , != 2.32.0\n"
    assert patch.edit_requirements(text, "requests", "2.31.0")[:2] == (text, 0)


def test_a_version_the_compatibility_gate_held_is_not_counted_fixed(make_repo, world, monkeypatch):
    """AC: BSA-AC-1504"""
    repo = make_repo({"requirements.txt": "flask==0.12\n", "legacy/requirements.txt": "flask==1.0\n"})
    ana, by = _planned(repo)
    monkeypatch.setattr(pipeline._CompatState, "gate", lambda self, plans, components: {"pypi|flask|1.0": "breaking"})
    out = _loop(repo, [by["0.12"], by["1.0"]], ana)
    assert [r["held"] for r in out["rounds"]] == [1, 1], out["rounds"]
    assert out["estimated_fixed_by_plan"] == 1 and out["after"]["vulns_estimated"] == 1


def test_a_patch_the_projects_tests_reverted_counts_nothing_as_fixed(make_repo, world, monkeypatch):
    """AC: BSA-AC-1504"""
    repo = make_repo({"requirements.txt": REQ})
    ana, by = _planned(repo)
    monkeypatch.setattr(pipeline._CompatState, "finish_runtime", lambda self: {"status": "regression", "reason": "1 test failed"})
    out = _loop(repo, [by["2.19.1"]], ana)
    assert out["status"] == "compat_runtime_reverted" and out["after"]["vulns_rescan"] == len(ana["vulns"])
    assert out["estimated_fixed_by_plan"] == 0 and out["after"]["vulns_estimated"] == len(ana["vulns"])


def test_a_later_edit_is_matched_by_its_file_whatever_version_is_read():
    """AC: BSA-AC-1504"""
    pending, done = {(_V1, "a.txt"): {}}, set()
    pipeline._track([_row("applied", "1.0.post1", "a.txt")], False, {_V1: {"a.txt"}}, {}, pending, done, set())
    assert pending == {} and done == {(_V1, "a.txt")}


def test_a_patch_that_was_reverted_counts_nothing_as_fixed(make_repo, world):
    """AC: BSA-AC-1504"""
    repo = make_repo({"requirements.txt": "requests==2.25.0\n"})
    ana, by = _planned(repo)
    out = _loop(repo, [dict(by["2.25.0"], safe_version="2.19.0")], ana)    # the "upgrade" has more advisories than before
    assert out["status"] == "regression_reverted"
    assert out["estimated_fixed_by_plan"] == 0 and out["after"]["vulns_estimated"] == len(ana["vulns"]) == 1


def test_a_declaration_a_bom_that_was_not_read_may_supply_is_reported_as_unchecked(tmp_path, make_repo):
    """AC: BSA-AC-1503"""
    dep = "<dependency><groupId>org.ex</groupId><artifactId>lib</artifactId>%s</dependency>"
    bom = ("<dependencyManagement><dependencies><dependency><groupId>org.ex</groupId><artifactId>bom</artifactId><version>1.0"
           "</version><type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement>")
    repo = make_repo({"pom.xml": "<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>a</artifactId>"
                                 "<version>1</version>%s<dependencies>%s%s</dependencies></project>\n"
                                 % (bom, dep % "<version>1.2.3</version>", dep % "<type>test-jar</type><classifier>tests</classifier>")})
    plan = dict(PLAN, ecosystem="maven", component="org.ex:lib", current_version="1.2.3", safe_version="1.5.0", files=["pom.xml"])
    out = patch.apply(repo, [plan], approved=True)
    assert [(r["status"], r["file"]) for r in out["results"]] == [("applied", "pom.xml")], out["results"]
    assert "org.ex:bom:1.0" in out["results"][0]["unchecked"]
    assert deliver.deliver(repo, out, target="folder", dest=str(tmp_path / "out"))["ok"]
    report = (tmp_path / "out" / "PATCH_REPORT.md").read_text(encoding="utf-8")
    assert "| applied | pom.xml (not checked: pom.xml also declares org.ex:lib without a version" in report


def test_a_module_that_takes_its_version_from_the_edited_parent_is_not_listed_as_left(make_repo):
    """AC: BSA-AC-1503"""
    dep = "<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>%s</dependency>"
    pom = "<project><modelVersion>4.0.0</modelVersion>%s</project>\n"
    child = "<parent><groupId>x</groupId><artifactId>parent</artifactId><version>1</version></parent><artifactId>%s</artifactId>"
    repo = make_repo({
        "pom.xml": pom % ("<groupId>x</groupId><artifactId>parent</artifactId><version>1</version><packaging>pom</packaging>"
                          "<dependencyManagement><dependencies>%s</dependencies></dependencyManagement><dependencies>%s</dependencies>"
                          % (dep % "<version>2.14.1</version>", dep % "")),
        "child/pom.xml": pom % (child % "child" + "<dependencies>%s</dependencies>" % (dep % "")),
        "other/pom.xml": pom % ("<groupId>y</groupId><artifactId>other</artifactId><version>1</version>"
                                "<dependencies>%s</dependencies>" % (dep % ""))})
    plan = dict(PLAN, ecosystem="maven", component="org.apache.logging.log4j:log4j-core", current_version="2.14.1",
                safe_version="2.17.1", files=["pom.xml", "child/pom.xml", "other/pom.xml"])
    out = patch.apply(repo, [plan], approved=True)
    assert [(r["status"], r["file"]) for r in out["results"]] == [("applied", "pom.xml"), ("manual", "other/pom.xml")], out["results"]
    detail = out["results"][0]["detail"]
    assert not detail.startswith("manual:") and "child/pom.xml takes the new version" in detail


# ------------------------------------------------------------------ copying ends, and fails as an answer (AC-1501)
def test_junctions_into_each_other_are_followed_once_and_a_dangling_one_is_left_out(tmp_path):
    """AC: BSA-AC-1501"""
    proj = tmp_path / "proj"
    _put(proj / "a" / "a.txt", "1\n")
    _put(proj / "b" / "b.txt", "2\n")
    _junction(proj / "b", proj / "a" / "to_b")
    _junction(proj / "a", proj / "b" / "to_a")
    (proj / "gone").mkdir()
    _junction(proj / "gone", proj / "dangling")
    (proj / "gone").rmdir()
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    assert res["ok"], res
    copied = [os.path.relpath(os.path.join(dp, f), res["path"]).replace(os.sep, "/")
              for dp, dns, fns in os.walk(res["path"]) for f in fns if ".git" not in dp]
    assert {"a/a.txt", "b/b.txt"} <= set(copied) and len(copied) <= 6, copied


def test_a_cycle_reached_through_another_junction_is_left_out_where_it_closes(tmp_path):
    """AC: BSA-AC-1501"""
    proj = tmp_path / "proj"
    for name in ("a", "b", "c"):
        _put(proj / name / (name + ".txt"), "1\n")
    _junction(proj / "b", proj / "a" / "to_b")
    _junction(proj / "c", proj / "b" / "to_c")
    _junction(proj / "b", proj / "c" / "to_b")             # b and c lead into each other, and a leads into b
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    assert res["ok"] and res["links_not_followed"] == []
    copied = sorted(os.path.relpath(os.path.join(dp, f), res["path"]).replace(os.sep, "/")
                    for dp, _, fns in os.walk(res["path"]) for f in fns if ".git" not in dp)
    assert copied == ["a/a.txt", "a/to_b/b.txt", "a/to_b/to_c/c.txt", "b/b.txt", "b/to_c/c.txt", "c/c.txt", "c/to_b/b.txt"], copied


@pytest.mark.parametrize("limit,unfollowed", [(500, []), (1, ["svc_b/"])])
def test_junctions_to_one_folder_are_all_copied_up_to_the_limit_and_the_rest_named(limit, unfollowed, tmp_path, monkeypatch):
    """AC: BSA-AC-1501"""
    monkeypatch.setattr(workspace, "_MAX_JUNCTIONS", limit)
    proj = tmp_path / "proj"
    _put(proj / "shared" / "requirements.txt", REQ)
    _junction(proj / "shared", proj / "svc_a")
    _junction(proj / "shared", proj / "svc_b")
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    copied = [n for n in ("shared", "svc_a", "svc_b") if os.path.isfile(os.path.join(res["path"], n, "requirements.txt"))]
    assert copied == (["shared", "svc_a"] if unfollowed else ["shared", "svc_a", "svc_b"])
    assert res["links_not_followed"] == unfollowed and res["lineage"].get("links_not_followed") == (", ".join(unfollowed) or None)


def test_a_chain_of_junctions_is_checked_once_per_folder_not_once_per_level(tmp_path, monkeypatch):
    """AC: BSA-AC-1501"""
    proj = tmp_path / "proj"
    for i in range(16):
        _put(proj / ("d%02d" % i) / "a.txt", "1\n")
    for i in range(15):
        _junction(proj / ("d%02d" % (i + 1)), proj / ("d%02d" % i) / "next")
    calls, realpath = [], os.path.realpath
    monkeypatch.setattr(os.path, "realpath", lambda p, **kw: calls.append(1) or realpath(p, **kw))
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    monkeypatch.undo()
    assert res["ok"] and res["links_not_followed"] == []
    folders = sum(len([d for d in dirs if d != ".git"]) for dp, dirs, _ in os.walk(res["path"]) if ".git" not in dp)
    assert folders == 136 and len(calls) < 5 * folders, len(calls)          # 16 + 15 + ... + 1 folders, each asked about once


def test_folders_that_differ_only_in_case_are_not_taken_for_one(tmp_path):
    """AC: BSA-AC-1501"""
    proj = tmp_path / "proj"
    proj.mkdir()
    if os.name != "nt" or subprocess.run(["fsutil", "file", "setCaseSensitiveInfo", str(proj), "enable"], capture_output=True).returncode:
        pytest.skip("this machine cannot make one folder case-sensitive")
    _put(proj / "FOO" / "upper.txt", "1\n")
    _put(proj / "foo" / "lower.txt", "2\n")
    _junction(proj / "foo", proj / "FOO" / "to_foo")
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    assert res["ok"] and res["links_not_followed"] == [] and os.path.isfile(os.path.join(res["path"], "FOO", "to_foo", "lower.txt"))


def test_a_folder_that_cannot_be_copied_is_an_error_not_an_exception(tmp_path, monkeypatch):
    """AC: BSA-AC-1501"""
    proj = tmp_path / "proj"
    _put(proj / "requirements.txt", REQ)

    def fail(src, dst, **kw):
        os.makedirs(dst, exist_ok=True)
        raise shutil.Error([(os.path.join(src, "requirements.txt"), dst, "locked")])

    monkeypatch.setattr(workspace.shutil, "copytree", fail)
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    assert res == {"ok": False, "error": "the folder could not be copied: 1 file(s), the first is requirements.txt"}
    assert os.listdir(tmp_path / "work") == []


# ------------------------------------------------------------------ history of every branch (AC-1502)
def test_a_detached_source_without_a_remote_keeps_the_commits_of_its_other_branches(tmp_path):
    """AC: BSA-AC-1502"""
    proj = _repo(tmp_path / "proj", {"a.txt": "1\n"})
    _put(proj / "a.txt", "2\n")
    run_git(str(proj), "commit", "-q", "-am", "second")
    run_git(str(proj), "checkout", "-q", "HEAD~1")
    res = workspace.prepare(str(proj), str(tmp_path / "work"))
    assert res["lineage"]["remote"] == "" and res["lineage"]["commit"] == run_git(str(proj), "rev-parse", "HEAD").strip()
    assert "second" in run_git(res["path"], "log", "--all", "--format=%s").split("\n")
    with open(os.path.join(res["path"], ".git", "config"), encoding="utf-8") as fh:
        assert "proj" not in fh.read()                              # the source's path is not left behind as a remote


@pytest.mark.parametrize("autocrlf", ["true", "false"])
def test_a_fix_delivered_in_place_keeps_each_files_line_endings_whatever_git_is_set_to(autocrlf, tmp_path):
    """AC: BSA-AC-1506"""
    files = {"requirements.txt": b"requests==2.19.1\nflask==1.0\n", "win/requirements.txt": b"requests==2.19.1\r\n# keep\r\n"}
    origin = _repo_bytes(tmp_path / "app", files)
    run_git(str(origin), "config", "core.autocrlf", autocrlf)               # "true" is what Git for Windows installs
    res = workspace.prepare(str(origin), str(tmp_path / "work"))
    out = patch.apply(res["path"], [dict(PLAN, files=sorted(files))], approved=True)
    assert out["status"] == "applied", out["results"]
    got = deliver.deliver(res["path"], out, target="inplace", origin=str(origin), allow_origin_write=True)
    assert got["ok"], got
    assert (origin / "requirements.txt").read_bytes() == b"requests==2.31.0\nflask==1.0\n"
    assert (origin / "win" / "requirements.txt").read_bytes() == b"requests==2.31.0\r\n# keep\r\n"


def test_a_commit_that_fails_leaves_nothing_staged(tmp_path, monkeypatch):
    """AC: BSA-AC-1500"""
    origin = _repo(tmp_path / "app", {"requirements.txt": REQ})
    res = workspace.prepare(str(origin), str(tmp_path / "work"))
    real = workspace.git

    def git(path, *args, **kw):
        return (1, "", "fatal: simulated commit failure") if "commit" in args else real(path, *args, **kw)

    monkeypatch.setattr(workspace, "git", git)
    out = patch.apply(res["path"], [dict(PLAN)], approved=True)
    monkeypatch.setattr(workspace, "git", real)
    assert out["status"] == "nothing_applied" and [r["status"] for r in out["results"]] == ["blocked"], out["results"]
    assert run_git(res["path"], "status", "--porcelain").strip() == ""
    assert run_git(res["path"], "diff", "--cached").strip() == ""


def test_every_rounds_commit_names_the_approved_digest(tmp_path, make_repo, world, monkeypatch):
    """AC: BSA-AC-1505"""
    repo = make_repo({"requirements.txt": "pyyaml==3.12\n", "svc/requirements.txt": "requests==2.19.1\n"})
    real, calls = pipeline.remediate.plan, []

    def plan(components, vulns):
        calls.append(1)
        return [dict(p, safe_version="2.20.0") if len(calls) == 1 and p["component"] == "requests" else p
                for p in real(components, vulns)]

    monkeypatch.setattr(pipeline.remediate, "plan", plan)
    rec = pipeline.run_project(repo, work_root=str(tmp_path / "work"), patch=True, approved=True, offline=True, use_llm=False,
                               scanner=FakeScanner(), run_arch=False, run_proposals=False, compat_mode="off",
                               cache_dir=str(tmp_path / "cache"))
    out = rec["patch"]
    assert [r["applied"] for r in out["rounds"]] == [2, 1], out["rounds"]
    log = run_git(out["delivery"]["where"], "log", "--format=%B%x00", out["base_commit"] + "..HEAD")
    commits = [c for c in log.split("\0") if c.strip()]
    assert len(commits) == 2 and all("approval digest: " + out["digest"] in c for c in commits), commits


def test_the_report_keeps_project_text_in_its_cell_and_mentions_nobody():
    """AC: BSA-AC-1507"""
    rows = [{"component": "@types/node", "from": "1.0\n| evil | 9 | 9 | applied |", "to": "2.0", "status": "applied",
             "files": ["a`b/package.json"]},
            {"component": "x<img src=y>", "from": "1", "to": "[click](https://example.invalid)", "status": "manual",
             "file": "p.json", "manual_command": "run npm install @scope/x@2"}]
    text = deliver._report_md({"digest": "d", "status": "applied", "results": rows, "note": "left @org/team alone"})
    table = [line for line in text.splitlines() if line.startswith("|")]
    assert len(table) == 4 and all(line.count("|") == 6 for line in table), table
    assert "| `@types/node` |" in table[2] and "`x<img src=y>`" in table[3] and "`[click](https://example.invalid)`" in table[3]
    for line in text.splitlines():
        outside = "".join(line.split("`")[::2])                                # what is not shown as code
        assert "@" not in outside and "<img" not in outside and "](" not in outside, line


def test_a_folder_delivery_names_the_files_an_earlier_one_left(tmp_path):
    """AC: BSA-AC-1508"""
    origin = _repo(tmp_path / "app", {"requirements.txt": REQ})
    res = workspace.prepare(str(origin), str(tmp_path / "work"))
    out = patch.apply(res["path"], [dict(PLAN)], approved=True)
    dest = tmp_path / "out"
    _put(dest / "files" / "package.json", "{}\n")                              # an earlier delivery put this here
    got = deliver.deliver(res["path"], out, target="folder", dest=str(dest))
    assert got["ok"] and got["files"] == 1 and got["stale_files"] == ["package.json"]
    assert (dest / "files" / "package.json").read_text(encoding="utf-8") == "{}\n"
    report = (dest / "PATCH_REPORT.md").read_text(encoding="utf-8")
    assert "Not part of this fix" in report and "- package.json" in report
    again = deliver.deliver(res["path"], out, target="folder", dest=str(tmp_path / "fresh"))
    assert again["ok"] and "stale_files" not in again and "Not part of this fix" not in (tmp_path / "fresh" / "PATCH_REPORT.md").read_text(encoding="utf-8")
