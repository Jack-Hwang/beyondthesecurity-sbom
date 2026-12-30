"""Round 52: NuGet manifest vs lockfile drift (the .NET extension, clean-room) - csproj
PackageReference parsing (managed versions as version_absent), packages.lock.json united
across target frameworks, the lock-drift family classes.
AC: BSA-AC-1567.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.nuget_lock_drift import (analyse, parse_csproj, parse_nuget_lock,
                                           write_report)

CSPROJ = """<?xml version="1.0"?>
<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
    <PackageReference Include="Serilog" Version="$(SerilogVersion)" />
    <PackageReference Include="Dapper" Version="2.1.0" />
    <PackageReference Include="AutoMapper" />
  </ItemGroup>
</Project>"""

LOCK = {
    "version": 1,
    "dependencies": {
        "net6.0": {
            "Newtonsoft.Json/13.0.3": {"type": "Direct", "resolved": True,
                                       "version": "13.0.3"},
            "Serilog/4.0.0": {"type": "Direct", "resolved": True, "version": "4.0.0"},
            "Transitive.A/1.0.0": {"type": "Transitive", "resolved": True, "version": "1.0.0"},
            "Unresolved.B/2.0.0": {"type": "Direct"},
        },
        "net7.0": {
            "Newtonsoft.Json/13.0.3": {"type": "Direct", "resolved": True, "version": "13.0.3"},
        },
    },
}


def _project(tmp_path, csproj=CSPROJ, lock=LOCK):
    (tmp_path / "app.csproj").write_text(csproj, encoding="utf-8")
    (tmp_path / "packages.lock.json").write_text(json.dumps(lock), encoding="utf-8")
    return str(tmp_path)


def test_parse_csproj_managed_versions(tmp_path):
    p = tmp_path / "app.csproj"
    p.write_text(CSPROJ, encoding="utf-8")
    deps = parse_csproj(str(p))
    assert deps["Newtonsoft.Json"] == "13.0.3"
    assert deps["Serilog"] is None                          # $(property) -> version_absent
    assert deps["AutoMapper"] is None                       # no Version attribute
    assert "Update" not in str(deps)


def test_parse_lock_union_frameworks(tmp_path):
    p = tmp_path / "packages.lock.json"
    p.write_text(json.dumps(LOCK), encoding="utf-8")
    lock = parse_nuget_lock(str(p))
    assert lock["Newtonsoft.Json"] == "13.0.3"
    assert int(lock["__frameworks__"]) == 2                 # two TFMs united
    assert "Unresolved.B" not in lock                       # unresolved is not a pin
    assert "Transitive.A" in lock                           # transitive pins count


def test_class_matrix(tmp_path):
    res = analyse(_project(tmp_path))
    assert res["counts"] == {"matched": 1, "drifted": 0, "manifest_only": 1,
                             "lock_only": 1, "version_absent": 2}
    # Newtonsoft matched 13.0.3; Dapper manifest_only (declared, not resolved in lock);
    # Serilog + AutoMapper version_absent (managed) taking precedence over any drift class;
    # lock_only = Transitive.A only (the unresolved entry is not a pin)
    va = {r["name"] for r in res["rows"] if r["cls"] == "version_absent"}
    assert va == {"Serilog", "AutoMapper"}


def test_absent_unmeasured_broken(tmp_path):
    void = tmp_path / "void"
    void.mkdir()
    assert analyse(str(void))["status"] == "absent"
    (tmp_path / "conly").mkdir()
    (tmp_path / "conly" / "a.csproj").write_text(CSPROJ, encoding="utf-8")
    assert analyse(str(tmp_path / "conly"))["status"] == "unmeasured"
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "a.csproj").write_text("<Project><broken>", encoding="utf-8")
    (tmp_path / "broken" / "packages.lock.json").write_text("{bad", encoding="utf-8")
    assert analyse(str(tmp_path / "broken"))["status"] == "unmeasured"


def test_report_written(tmp_path):
    res = analyse(_project(tmp_path))
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "TFM" in md and "수동 명령" in md
    assert json.load(open(arts[1], encoding="utf-8"))["frameworks"] == 2


def test_cli_nuget_lock_drift(tmp_path):
    from bts_sbom_app.cli import main
    _project(tmp_path)
    rc = main(["nuget-lock-drift", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "nuget_lock_drift.json")
