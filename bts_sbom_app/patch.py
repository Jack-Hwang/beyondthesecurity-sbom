"""Approved patching of dependency manifests (never the origin, never a lockfile hash).

Pipeline contract
  * ``apply()`` without ``approved=True`` changes 0 files and returns the plan (status ``not_approved``).
  * With approval it edits the MANIFEST that declares the dependency (requirements*.txt, package.json, go.mod,
    Cargo.toml, pom.xml, composer.json, Gemfile). Lockfiles are never hand-edited (their integrity hashes cannot be
    recomputed offline) - a ready-to-run regeneration command is returned instead (``manual_command``).
  * An upgrade that would violate an upper bound / needs a module-path change is reported as ``blocked``,
    never silently forced.
  * Each edit is a pure text function (unit-testable); results are committed on a fix branch of the work copy.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from . import engine, versions, workspace

Edit = Tuple[str, int, str]      # (new_text, n_changes, detail) ; detail starting with "blocked:" = refused


# ------------------------------------------------------------------ pure text edits
_REQ_LINE = re.compile(r"^(?P<pre>\s*)(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[^\]]*\])?\s*"
                       r"(?P<spec>(?:(?:===|==|~=|>=|<=|!=|>|<)\s*[^\s;#,]+\s*,?\s*)+)(?P<rest>.*)$")


def edit_requirements(text: str, name: str, new: str) -> Edit:
    canon = engine._canon("pypi", name)
    out: List[str] = []
    n = 0
    detail = ""
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        eol = line[len(body):]
        m = _REQ_LINE.match(body)
        if not m or engine._canon("pypi", m.group("name")) != canon:
            out.append(line)
            continue
        clauses = [c.strip() for c in m.group("spec").split(",") if c.strip()]
        new_clauses: List[str] = []
        blocked = ""
        for cl in clauses:
            mm = re.match(r"(===|==|~=|>=|<=|!=|>|<)\s*(\S+)$", cl)
            if not mm:
                new_clauses.append(cl)
                continue
            op, ver = mm.groups()
            if op in ("==", "==="):
                new_clauses.append("%s%s" % (op, new))
            elif op in (">=", "~=") and versions.compare(ver, new) < 0:
                new_clauses.append("%s%s" % (op, new))
            elif op == "<" and versions.compare(new, ver) >= 0:
                blocked = "upper bound <%s excludes %s" % (ver, new)
                new_clauses.append(cl)
            elif op == "<=" and versions.compare(new, ver) > 0:
                blocked = "upper bound <=%s excludes %s" % (ver, new)
                new_clauses.append(cl)
            else:
                new_clauses.append(cl)
        if blocked:
            detail = "blocked: " + blocked
            out.append(line)
            continue
        if [re.sub(r"\s", "", c) for c in clauses] == [re.sub(r"\s", "", c) for c in new_clauses]:    # spacing is no update
            out.append(line)
            continue
        rewritten = "%s%s%s%s%s" % (m.group("pre"), m.group("name"), m.group("extras") or "", ",".join(new_clauses),
                                    (" " + m.group("rest").lstrip()) if m.group("rest").strip() else "")
        out.append(rewritten + eol)
        n += 1 if rewritten != body else 0
    return "".join(out), n, detail or ("%d line(s) updated" % n)


def _indent_of(text: str) -> str:
    m = re.search(r'\n([ \t]+)"', text)
    return m.group(1) if m else "  "


def _declares(old: str, new: str) -> bool:
    """Whether a version constraint already names ``new`` (behind at most one leading operator)."""
    return re.sub(r"^\s*(\^|~>|~|>=|==|=)?\s*v?", "", old).strip() == new


def _range_prefix(old: str) -> str:
    m = re.match(r"^\s*([\^~]|>=|=)?\s*v?\d", old or "")
    return (m.group(1) or "") if m and m.group(1) in ("^", "~") else ("^" if not old or not re.match(r"^\s*=?\s*v?\d", old) else "")


_NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


def edit_package_json(text: str, name: str, new: str, *, lock_flavor: str = "npm") -> Edit:
    try:
        doc = json.loads(text)
    except ValueError as exc:
        return text, 0, "blocked: package.json is not valid JSON (%s)" % str(exc)[:60]
    n = 0
    where: List[str] = []
    declared = [str(doc[sec][name]) for sec in _NPM_SECTIONS if isinstance(doc.get(sec), dict) and name in doc[sec]]
    if declared and all(_declares(old, new) for old in declared):     # never rewritten just to be reformatted
        return text, 0, "already declares %s %s" % (name, new)
    for sec in _NPM_SECTIONS:
        d = doc.get(sec)
        if isinstance(d, dict) and name in d:
            old = str(d[name])
            if re.match(r"^(git|http|file|link|workspace|npm:|github:)", old):
                return text, 0, "blocked: %s uses a non-registry specifier %r" % (name, old[:40])
            d[name] = _range_prefix(old) + new
            n += 1
            where.append(sec)
    if n:
        pat = re.compile(r'("%s"\s*:\s*")([^"]*)(")' % re.escape(name))
        ind = _indent_of(text)
        # minimal-diff path: regex replace the version string inside the matched sections
        new_text = text
        for sec in where:
            m = re.search(r'"%s"\s*:\s*\{.*?\n?\s*\}' % sec, new_text, re.S)
            if m:
                block = m.group(0)
                nb = pat.sub(lambda mm: mm.group(1) + _range_prefix(mm.group(2)) + new + mm.group(3), block, count=1)
                new_text = new_text[:m.start()] + nb + new_text[m.end():]
        if new_text != text:
            return new_text, n, "direct dependency in " + ",".join(where)
        return json.dumps(doc, indent=ind, ensure_ascii=False) + ("\n" if text.endswith("\n") else ""), n, \
            "direct dependency in " + ",".join(where) + " (reformatted)"
    key = {"npm": "overrides", "yarn": "resolutions"}.get(lock_flavor, "overrides")
    if lock_flavor == "pnpm":
        pn = doc.setdefault("pnpm", {})
        ov = pn.setdefault("overrides", {})
    else:
        ov = doc.setdefault(key, {})
    if not isinstance(ov, dict):
        return text, 0, "blocked: %s is not an object" % key
    if ov.get(name) == new:
        return text, 0, "already declares %s %s" % (name, new)
    ov[name] = new
    return json.dumps(doc, indent=_indent_of(text), ensure_ascii=False) + ("\n" if text.endswith("\n") else ""), 1, \
        "transitive dependency pinned via %s (needs lockfile regeneration)" % ("pnpm.overrides" if lock_flavor == "pnpm" else key)


def edit_go_mod(text: str, module: str, new: str) -> Edit:
    ver = new if new.startswith("v") else "v" + new
    mj = versions.major(ver) or 0
    if mj >= 2 and not re.search(r"/v\d+$", module) and "gopkg.in" not in module:
        return text, 0, "blocked: v%d needs a module path change (%s/v%d) and import rewrites" % (mj, module, mj)
    pat = re.compile(r"^(\s*(?:require\s+)?)(%s)(\s+)(v[^\s]+)(.*)$" % re.escape(module), re.M)
    count = 0

    def sub(m: "re.Match[str]") -> str:
        nonlocal count
        if m.group(4) == ver:
            return m.group(0)
        count += 1
        return m.group(1) + m.group(2) + m.group(3) + ver + m.group(5)

    return pat.sub(sub, text), count, "%d require line(s) updated (run `go mod tidy` to refresh go.sum)" % count


def edit_cargo_toml(text: str, crate: str, new: str) -> Edit:
    n = 0

    def pref(old: str) -> str:
        m = re.match(r"^\s*(\^|~|=|>=)?", old)
        return (m.group(1) or "") if m else ""

    def s1(m: "re.Match[str]") -> str:
        nonlocal n
        n += 1
        return m.group(1) + pref(m.group(2)) + new + m.group(3)

    t = re.sub(r'(^\s*%s\s*=\s*")([^"]*)(")' % re.escape(crate), s1, text, flags=re.M)
    t = re.sub(r'(^\s*%s\s*=\s*\{[^}\n]*?\bversion\s*=\s*")([^"]*)(")' % re.escape(crate), s1, t, flags=re.M)
    t = re.sub(r'(\[(?:dev-|build-)?dependencies\.%s\][^\[]*?\bversion\s*=\s*")([^"]*)(")' % re.escape(crate), s1, t, flags=re.S)
    return t, n, "%d requirement(s) updated (run `cargo update -p %s` to refresh Cargo.lock)" % (n, crate)


def edit_pom_xml(text: str, ga: str, new: str) -> Edit:
    if ":" not in ga:
        return text, 0, "blocked: maven component name is not group:artifact"
    g, a = ga.split(":", 1)
    n = 0
    detail = ""
    prop_updates: List[Tuple[str, str]] = []

    def sub(m: "re.Match[str]") -> str:
        nonlocal n, detail
        blk = m.group(0)
        if "<groupId>%s</groupId>" % g not in blk or "<artifactId>%s</artifactId>" % a not in blk:
            return blk
        vm = re.search(r"<version>\s*([^<]*?)\s*</version>", blk)
        if not vm:
            detail = "manual: version is managed by a parent/BOM - add a dependencyManagement override pinning %s" % ga
            return blk
        v = vm.group(1)
        pm = re.fullmatch(r"\$\{([^}]+)\}", v)
        if pm:
            prop_updates.append((pm.group(1), new))
            return blk
        n += 1
        return blk[:vm.start(1)] + new + blk[vm.end(1):]

    t = re.sub(r"<dependency>.*?</dependency>", sub, text, flags=re.S)
    for prop, nv in prop_updates:
        t2, k = re.subn(r"(<%s>\s*)[^<]*?(\s*</%s>)" % (re.escape(prop), re.escape(prop)), lambda m: m.group(1) + nv + m.group(2), t, count=1)
        if k:
            t, n = t2, n + 1
            detail = "version property <%s> updated (affects every dependency using it)" % prop
    if n and detail.startswith("manual:"):                 # another block of this file was updated: that note is not about it
        detail = ""
    return t, n, detail or ("%d dependency version(s) updated" % n)


def edit_composer_json(text: str, name: str, new: str) -> Edit:
    try:
        doc = json.loads(text)
    except ValueError:
        return text, 0, "blocked: composer.json is not valid JSON"
    n = 0
    declared = [str(doc[sec][name]) for sec in ("require", "require-dev") if isinstance(doc.get(sec), dict) and name in doc[sec]]
    if declared and all(_declares(old, new) for old in declared):
        return text, 0, "already declares %s %s" % (name, new)
    for sec in ("require", "require-dev"):
        d = doc.get(sec)
        if isinstance(d, dict) and name in d:
            d[name] = _range_prefix(str(d[name])) + new
            n += 1
    if not n:
        return text, 0, "manual: transitive composer dependency - run `composer update %s`" % name
    return json.dumps(doc, indent=_indent_of(text), ensure_ascii=False) + ("\n" if text.endswith("\n") else ""), n, \
        "composer.json updated (run `composer update %s` to refresh composer.lock)" % name


def edit_gemfile(text: str, name: str, new: str) -> Edit:
    pat = re.compile(r"""^(\s*gem\s+['"]%s['"])(?:\s*,\s*['"]([^'"]*)['"])?""" % re.escape(name), re.M)
    n = 0

    def sub(m: "re.Match[str]") -> str:
        nonlocal n
        n += 1
        old = m.group(2) or ""
        op = (re.match(r"^\s*(~>|>=|=)?", old).group(1) or "~>") if old else ">="
        return "%s, '%s %s'" % (m.group(1), op, new)

    found = pat.search(text)
    if found and found.group(2) and _declares(found.group(2), new):
        return text, 0, "already declares %s %s" % (name, new)
    t = pat.sub(sub, text, count=1)
    return t, n, ("Gemfile constraint updated (run `bundle update %s`)" % name) if n else \
        "manual: transitive gem (not declared in Gemfile) - run `bundle update --conservative %s`" % name


# ------------------------------------------------------------------ file routing
_LOCK_TO_MANIFEST = {"package-lock.json": "package.json", "npm-shrinkwrap.json": "package.json", "yarn.lock": "package.json",
                     "pnpm-lock.yaml": "package.json", "bun.lock": "package.json", "cargo.lock": "Cargo.toml",
                     "gemfile.lock": "Gemfile",
                     "composer.lock": "composer.json", "go.sum": "go.mod"}
_MANUAL_CMD = {"poetry.lock": "poetry update {name}", "pipfile.lock": "pipenv update {name}",
               "pubspec.lock": "dart pub upgrade {name}", "mix.lock": "mix deps.update {name}",
               "gradle.lockfile": "update the version in build.gradle, then ./gradlew dependencies --write-locks",
               "packages.lock.json": "dotnet add package {name} --version {to}", "conanfile.txt": "edit the requires line",
               "conanfile.py": "edit the requires line", "vcpkg.json": "edit the version>= constraint in vcpkg.json",
               "build.gradle": "edit the dependency version in build.gradle(.kts)", "build.gradle.kts": "edit the dependency version in build.gradle.kts"}
_REGEN = {"package.json": "npm install --package-lock-only --ignore-scripts  (or yarn/pnpm/bun equivalent)",
          "go.mod": "go mod tidy", "Cargo.toml": "cargo update -p {name}", "Gemfile": "bundle update {name}",
          "composer.json": "composer update {name}", "pom.xml": "mvn -q versions:display-dependency-updates"}


def _target_of(f: str, root: str) -> Optional[Tuple[str, str]]:
    """(manifest_rel, kind) to edit for the version listed in ``f``; None when no file here stands for it."""
    d, base = os.path.split(f)
    low = base.lower()
    # "requirements*.txt/in" AND the suffixed forms projects actually use (ci.requirements.txt,
    # dev-requirements.txt - measured: mbedtls scripts/ci.requirements.txt came back manual, P-08);
    # edit_requirements degrades to a 0-line update when the file declares nothing, so the wider
    # net cannot mis-edit an unrelated manifest
    if re.match(r"^(requirements.*|constraints.*)\.(txt|in)$", low) or low.endswith(("requirements.txt", "requirements.in")):
        return f, "requirements"
    if low in ("package.json", "go.mod", "pom.xml", "composer.json", "gemfile"):
        return f, low
    if low == "cargo.toml":
        return f, "cargo"
    if low in _LOCK_TO_MANIFEST:
        mf = os.path.join(d, _LOCK_TO_MANIFEST[low]).replace("\\", "/")
        if os.path.isfile(os.path.join(root, mf)):
            return mf, {"package.json": "package.json", "Cargo.toml": "cargo", "Gemfile": "gemfile",
                        "composer.json": "composer.json", "go.mod": "go.mod"}[_LOCK_TO_MANIFEST[low]]
    return None


def _targets_for(plan: Dict[str, Any], root: str) -> List[Tuple[str, str]]:
    """[(manifest_rel, kind)] the files to edit for this plan: every one that carries the vulnerable version."""
    out = [t for t in (_target_of(f, root) for f in plan.get("files") or []) if t]
    seen = set()
    return [t for t in out if not (t in seen or seen.add(t))]


def files_of(plan: Dict[str, Any], root: str) -> List[str]:
    """The names a result row of ``plan`` can carry: each manifest edited for it, and each listed file no manifest stands for."""
    return [rel for rel, _ in _targets_for(plan, root)] + [f for f in plan.get("files") or [] if _target_of(f, root) is None]


def _by_hand(plan: Dict[str, Any], f: str) -> str:
    cmd = _MANUAL_CMD.get(f.lower().rsplit("/", 1)[-1], "")
    return cmd.format(name=plan["component"], to=plan["safe_version"]) if cmd else \
        "edit the dependency declaration of %s to >= %s, then regenerate the lockfile" % (plan["component"], plan["safe_version"])


def _lock_flavor(root: str, manifest_rel: str) -> str:
    d = os.path.dirname(os.path.join(root, manifest_rel))
    if os.path.isfile(os.path.join(d, "yarn.lock")):
        return "yarn"
    if os.path.isfile(os.path.join(d, "pnpm-lock.yaml")):
        return "pnpm"
    if os.path.isfile(os.path.join(d, "bun.lock")):
        return "bun"
    return "npm"


def _edit(kind: str, text: str, plan: Dict[str, Any], root: str, rel: str) -> Edit:
    name, new = plan["component"], plan["safe_version"]
    if kind == "requirements":
        return edit_requirements(text, name, new)
    if kind == "package.json":
        return edit_package_json(text, name, new, lock_flavor=_lock_flavor(root, rel))
    if kind == "go.mod":
        return edit_go_mod(text, name, new)
    if kind == "cargo":
        return edit_cargo_toml(text, name, new)
    if kind == "pom.xml":
        return edit_pom_xml(text, name, new)
    if kind == "composer.json":
        return edit_composer_json(text, name, new)
    if kind == "gemfile":
        return edit_gemfile(text, name, new)
    return text, 0, "blocked: no patcher for %s" % kind


# ------------------------------------------------------------------ approval + apply
def _index(root: str) -> List[Tuple[str, str, str]]:
    """(tag, mode, path) of every index entry of the work copy (``ls-files -s -v``)."""
    _, listing, _ = workspace.git(root, "ls-files", "-s", "-v", "-z")
    rows = (entry.partition("\t") for entry in listing.split("\0") if "\t" in entry)
    return [(meta.split()[0], meta.split()[1], path) for meta, _, path in rows]


def _cannot_commit(root: str, rel: str, index: List[Tuple[str, str, str]]) -> str:
    """Why an edit of ``rel`` could not become part of the fix commit ("" = it can): such a file is not edited, because the
    change would be dropped from the branch, the patch and the push."""
    name = os.path.normcase(rel)
    for tag, mode, path in index:
        if mode == "160000" and name.startswith(os.path.normcase(path) + os.sep):
            return "%s is inside the git submodule %s: fix it in that repository" % (rel, path)
        if name == os.path.normcase(path) and (tag == "S" or tag.islower()) and os.path.isfile(os.path.join(root, rel)):
            return "%s is hidden from git (assume-unchanged or skip-worktree), so a change to it would not be committed" % rel
    if workspace.git(root, "check-ignore", "-q", "--", rel)[0] == 0:
        return "%s is ignored by git, so a change to it cannot be committed or delivered" % rel
    return ""


def approval_digest(plans: List[Dict[str, Any]]) -> str:
    items = sorted((p["ecosystem"], p["component"], p["current_version"], p.get("safe_version") or "") for p in plans
                   if p.get("status") == "upgrade")
    return hashlib.sha256(json.dumps(items).encode()).hexdigest()[:16]


def apply(root: str, plans: List[Dict[str, Any]], *, approved: bool, token: Optional[str] = None, dry_run: bool = False,
          branch: str = "bts-sbom/auto-fix", only_verified: bool = False, hold: Optional[Dict[str, str]] = None,
          approved_as: Optional[str] = None) -> Dict[str, Any]:
    """``hold`` maps ``compat.plan_key`` -> reason: those plans are skipped (status ``held``) while the rest still apply. The
    approval digest is computed over ALL upgrade plans, so holding never invalidates what the reviewer approved - a held plan
    only makes the applied change strictly smaller than the approved one.  ``approved_as`` is the digest the reviewer approved
    when this call is a later round of that approval: the commit names it."""
    ups = [p for p in plans if p.get("status") == "upgrade" and p.get("safe_version")]
    digest = approval_digest(ups)
    out: Dict[str, Any] = {"approved": bool(approved), "digest": digest, "results": [], "changed_files": [],
                           "branch": None, "commit": None, "dry_run": dry_run}
    if not approved:
        out["status"] = "not_approved"
        out["note"] = "no file was changed: patching needs explicit approval (approved=true)"
        return out
    if token is not None and token != digest:
        out["status"] = "digest_mismatch"
        out["note"] = "approval token does not match the current plan (plan changed since it was reviewed)"
        return out
    pending: Dict[str, str] = {}                 # rel -> current (possibly edited) text
    base_sha = workspace.head(root).get("commit", "") if os.path.isdir(os.path.join(root, ".git")) else ""
    index = _index(root) if base_sha else []
    originals: Dict[str, str] = {}
    for p in ups:
        hk = "|".join((str(p.get("ecosystem") or "").lower(), engine._canon(str(p.get("ecosystem") or ""), p["component"]), str(p["current_version"])))
        if (p.get("verification") or {}).get("exists") is False:      # AC-1324/1326: an unpublished version is never written - approved or not
            rel = p.get("relocation") or {}
            detail = "blocked: %s is not published on Maven Central for %s" % (p["safe_version"], p["component"])
            if rel.get("to"):
                detail += "; the coordinate is relocated to %s%s - switch the dependency to it instead" % (
                    rel["to"], (" (%s)" % rel["message"]) if rel.get("message") else "")
            out["results"].append({"component": p["component"], "ecosystem": p["ecosystem"], "from": p["current_version"], "to": p["safe_version"],
                                   "status": "blocked", "file": "", "detail": detail})
            continue
        if hold and hk in hold:
            out["results"].append({"component": p["component"], "ecosystem": p["ecosystem"], "from": p["current_version"], "to": p["safe_version"],
                                   "status": "held", "file": "", "detail": "compat: " + hold[hk]})
            continue
        if only_verified and p["verification"].get("clean") is not True:
            out["results"].append({"component": p["component"], "from": p["current_version"], "to": p["safe_version"],
                                   "status": "skipped", "detail": "only_verified: candidate not verified clean"})
            continue
        targets = _targets_for(p, root)
        done: List[Tuple[str, str, str]] = []                  # (manifest, the file written, detail)
        missed: List[Dict[str, Any]] = []                      # each file that still carries the version, and why
        for rel, kind in targets:
            fp = os.path.join(root, rel)
            if not workspace.within(fp, root):                     # a link out of the work copy is never written through
                missed.append({"file": rel, "status": "blocked", "detail": "%s leads outside the work copy - not edited" % rel})
                continue
            # the file that is really written (an in-tree link names another one): one pending text per file, and git adds it
            real = os.path.relpath(os.path.realpath(fp), os.path.realpath(root)).replace(os.sep, "/")
            if any(real == written for _, written, _ in done):     # another name of a file just edited
                continue
            why = _cannot_commit(root, real, index) if base_sha else ""
            if why:
                missed.append({"file": rel, "status": "blocked", "detail": why})
                continue
            text = pending.get(real)
            if text is None:
                try:
                    with open(fp, "r", encoding="utf-8", newline="") as fh:
                        text = originals[real] = fh.read()
                except (OSError, UnicodeDecodeError) as exc:       # one unreadable file never stops the other fixes
                    missed.append({"file": rel, "status": "manual", "detail": "cannot read %s: %s" % (rel, exc)})
                    continue
            mark = "\ufeff" if text.startswith("\ufeff") else ""          # editors see the text without it, the file keeps it
            new_text, n, detail = _edit(kind, text[len(mark):], p, root, rel)
            new_text = mark + new_text
            if n and new_text == text and not detail.startswith("blocked:"):     # "applied" means the file changed
                n, detail = 0, "already declares %s %s" % (p["component"], p["safe_version"])
            if n and not detail.startswith("blocked:"):
                pending[real] = new_text
                done.append((rel, real, detail))
                continue
            row = {"file": rel, "status": "blocked" if detail.startswith("blocked:") else "manual",
                   "detail": "%s: %s" % (rel, detail or "no line declaring %s was changed" % p["component"])}
            if detail.startswith("manual:"):                       # nothing is wrong - a human/tool must run a command
                m = re.search(r"run `([^`]+)`", detail)
                row["manual_command"] = m.group(1) if m else detail[len("manual:"):].strip()
            elif detail.startswith("already declares") and os.path.basename(rel) in _REGEN:      # only the lockfile is behind
                row["manual_command"] = _REGEN[os.path.basename(rel)].format(name=p["component"])
            missed.append(row)
        for f in p.get("files") or []:                             # a listed file no manifest here stands for stays as it is
            if _target_of(f, root) is None:
                missed.append({"file": f, "status": "manual", "manual_command": _by_hand(p, f),
                               "detail": "no manifest edit possible for %s (lock-only or unsupported ecosystem)" % f})
        row = {"component": p["component"], "ecosystem": p["ecosystem"], "from": p["current_version"], "to": p["safe_version"]}
        if done:
            out["results"].append(dict(row, status="applied", file=done[0][0], files=[rel for rel, _, _ in done],
                                       detail=done[0][2] if len(done) == 1 else "; ".join("%s: %s" % (rel, d) for rel, _, d in done)))
            out["results"].extend(dict(row, **m) for m in sorted(missed, key=lambda m: m["status"] == "blocked"))
            continue
        row.update(status="blocked" if any(m["status"] == "blocked" for m in missed) else "manual", file="",
                   detail="; ".join(m["detail"] for m in missed)[:600]
                   or "no manifest edit possible for ? (lock-only or unsupported ecosystem)")
        if row["status"] == "manual":
            row["manual_command"] = next((m["manual_command"] for m in missed if m.get("manual_command")),
                                         _by_hand(p, (p.get("files") or [""])[0]))
        out["results"].append(row)
    regen: List[str] = []
    for rel in pending:
        base = os.path.basename(rel)
        if base in _REGEN:
            regen.append("%s: %s" % (rel, _REGEN[base].format(name="<pkg>")))
    out["regenerate"] = regen
    out["changed_files"] = sorted(pending)
    if dry_run or not pending:
        out["status"] = "dry_run" if dry_run else "nothing_applied"
        out["preview"] = {rel: txt for rel, txt in list(pending.items())[:5]} if dry_run else {}
        return out
    for rel, txt in pending.items():
        with open(os.path.join(root, rel), "w", encoding="utf-8", newline="") as fh:
            fh.write(txt)
    out["status"] = "applied"
    if base_sha:
        workspace.git(root, "checkout", "-q", "-B", branch)
        workspace.git(root, "--literal-pathspecs", "add", "--", *sorted(pending))
        rc, _, err = workspace.git(root, "commit", "-q", "-m",
                                   "bts-sbom: dependency security update (%d change(s))\n\napproval digest: %s" % (
                                       sum(1 for r in out["results"] if r["status"] == "applied"), approved_as or digest))
        out["branch"] = branch
        out["commit"] = workspace.head(root).get("commit") if rc == 0 else None
        out["base_commit"] = base_sha
        if rc != 0:
            out["commit_error"] = err.strip()[-200:]
        _, listing, _ = workspace.git(root, "diff", "--no-ext-diff", "--no-textconv", "--name-only", "-z", base_sha, "HEAD")
        dropped = sorted(set(pending) - set(listing.split("\0")))
        if dropped:                      # "applied" means it is in the fix commit: anything else is put back and named
            _not_applied(root, out, dropped, originals)
    _check_poms(root, out)
    return out


def _check_poms(root: str, out: Dict[str, Any]) -> None:
    """The POM rows, checked after the edits with the scan's own Maven model (offline).  A module listed as "manual" whose
    component now resolves only to the new version (its parent was edited) has nothing left to do, so its row is dropped.  An
    edited POM where a declaration still resolves to the old version gets a "manual" row of its own, and so does a declaration
    with no version although every parent and BOM was read.  When one was not read, it may supply that version: the applied
    row then says the declaration was not checked, because nothing here shows what there is to do."""
    applied = {(r["component"], r["from"]): r for r in out["results"] if r["status"] == "applied"}
    keep: List[Dict[str, Any]] = []
    for r in out["results"]:
        row = applied.get((r["component"], r["from"]))
        if (row is not None and r["status"] == "manual" and str(r.get("file") or "").lower().endswith("pom.xml")
                and _pom_versions(root, r["file"], r["component"])[0] == {r["to"]}):
            row["detail"] += "; %s takes the new version from a POM edited here" % r["file"]
            continue
        keep.append(r)
    for r in applied.values():
        for rel in (rel for rel in r.get("files") or [] if rel.lower().endswith("pom.xml")):
            versions, unread = _pom_versions(root, rel, r["component"])
            if r["from"] in versions:
                why = "still resolves to %s" % r["from"]
            elif "" not in versions:
                continue
            elif not unread:
                why = "has no version that can be resolved here"
            else:
                r["unchecked"] = "; ".join(filter(None, [r.get("unchecked"), "%s also declares %s without a version, and what "
                                                         "may supply it was not read (%s)" % (rel, r["component"], unread[0])]))
                continue
            row = {k: r[k] for k in ("component", "ecosystem", "from", "to")}
            keep.append(dict(row, status="manual", file=rel, detail="%s: another declaration of %s %s" % (rel, r["component"], why)))
    out["results"] = keep


def _pom_versions(root: str, rel: str, ga: str) -> Tuple[set, List[str]]:
    """(the versions this POM's declarations of ``ga`` resolve to, "" for one with none, and {""} when the POM cannot be read;
    the parents and BOMs that were not read)."""
    from bts_sbom._internal import maven_pom
    path = os.path.join(root, rel)
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return {""}, []
    ctx = maven_pom.PomContext(fetcher=None)                  # only POMs of the work copy are read
    ctx.roots = [maven_pom.allowed_root(root)]
    res = maven_pom.resolve_pom(text, path, ctx=ctx)
    return ({""} if res.error else {d.version for d in res.deps if d.name == ga}), res.missing


def _not_applied(root: str, out: Dict[str, Any], dropped: List[str], originals: Dict[str, str]) -> None:
    for rel in dropped:
        with open(os.path.join(root, rel), "w", encoding="utf-8", newline="") as fh:
            fh.write(originals[rel])
    workspace.git(root, "--literal-pathspecs", "reset", "-q", "HEAD", "--", *dropped)       # nothing rejected stays staged

    def written(rel: str) -> str:
        return os.path.relpath(os.path.realpath(os.path.join(root, rel)), os.path.realpath(root)).replace(os.sep, "/")

    rows: List[Dict[str, Any]] = []
    for res in out["results"]:
        if res["status"] != "applied":
            rows.append(res)
            continue
        kept = [rel for rel in res["files"] if written(rel) not in dropped]
        if kept:
            rows.append(dict(res, file=kept[0], files=kept))
        for rel in (rel for rel in res["files"] if rel not in kept):
            row = {k: res[k] for k in ("component", "ecosystem", "from", "to")}
            rows.append(dict(row, status="blocked", file=rel if kept else "",
                             detail="%s could not be committed, so it was left unchanged%s" % (
                                 rel, (": " + out["commit_error"]) if out.get("commit_error") else "")))
    out["results"] = rows
    out["changed_files"] = [rel for rel in out["changed_files"] if rel not in dropped]
    if not out["changed_files"]:
        out.update(status="nothing_applied", branch=None, commit=None)


def revert(root: str, base_commit: str) -> bool:
    """Hard-reset the WORK COPY to the pre-patch commit (used when a re-scan shows a regression)."""
    rc, _, _ = workspace.git(root, "reset", "-q", "--hard", base_commit)
    return rc == 0


def write_diff(root: str, base_commit: str, path: str, files: Optional[List[str]] = None) -> bool:
    """The fix exactly as git records it - every byte and line ending, whatever its size - into the file ``path`` (AC-1506);
    of ``files`` only, when given."""
    rc, _, _ = workspace.git(root, "--literal-pathspecs", "diff", "--no-ext-diff", "--no-textconv", "--binary", "--src-prefix=a/",
                             "--dst-prefix=b/", "--output=" + os.path.abspath(path), base_commit, "HEAD", "--", *(files or []))
    return rc == 0


def changed_between(root: str, base_commit: str) -> Optional[List[str]]:
    rc, out, _ = workspace.git(root, "diff", "--no-ext-diff", "--no-textconv", "--name-only", "-z", base_commit, "HEAD")
    return [rel for rel in out.split("\0") if rel] if rc == 0 else None


def diff(root: str, base_commit: str, limit: Optional[int] = 80000) -> Dict[str, str]:
    _, stat, _ = workspace.git(root, "diff", "--no-ext-diff", "--no-textconv", "--stat", base_commit, "HEAD")
    _, full, _ = workspace.git(root, "diff", "--no-ext-diff", "--no-textconv", base_commit, "HEAD")
    return {"stat": stat[-2000:], "patch": full[:limit]}
