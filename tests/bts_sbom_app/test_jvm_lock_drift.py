"""Round 33: JVM manifest vs lockfile drift (the Maven and Gradle extension of the
lock-drift axis, clean-room) - pom.xml vs maven-lockfile.json, build.gradle vs
gradle.lockfile, version_absent counted separately, unmeasured when a side is missing.
AC: BSA-AC-1548.
"""
from __future__ import annotations

import json
import os

from bts_sbom_app.jvm_lock_drift import (analyse_gradle, analyse_maven, analyse_project,
                                         parse_gradle_lock, parse_pom, write_report)

POM = """<?xml version="1.0"?>
<project><dependencies>
  <dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.14.0</version></dependency>
  <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId><version>${guava.version}</version></dependency>
  <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version></dependency>
</dependencies></project>"""

MAVEN_LOCK = {"dependencies": [
    {"groupId": "org.apache.commons", "artifactId": "commons-lang3", "version": "3.14.0", "scope": "compile"},
    {"groupId": "com.google.guava", "artifactId": "guava", "version": "32.1.3-jre", "scope": "compile"},
    {"groupId": "org.orphan", "artifactId": "stray", "version": "1.0.0", "scope": "runtime"},
]}

BUILD_GRADLE = """dependencies {
    implementation 'org.slf4j:slf4j-api:2.0.7'
    implementation "com.fasterxml.jackson.core:jackson-databind:2.15.0"
    testImplementation 'junit:junit:4.13.2'
}"""

GRADLE_LOCK = """# This is a Gradle generated file for dependency locking.
# Manual edits can break the build and are not supported.
org.slf4j:slf4j-api:2.0.7=compileClasspath,runtimeClasspath
com.fasterxml.jackson.core:jackson-databind:2.13.0=runtimeClasspath
empty=annotationProcessor
"""


def test_pom_property_versions_read_as_managed(tmp_path):
    p = tmp_path / "pom.xml"
    p.write_text(POM, encoding="utf-8")
    deps = parse_pom(str(p))
    assert deps[("org.apache.commons", "commons-lang3")] == "3.14.0"
    assert deps[("com.google.guava", "guava")] is None        # ${property} -> version_absent


def test_maven_class_matrix(tmp_path):
    pom = tmp_path / "pom.xml"
    pom.write_text(POM, encoding="utf-8")
    lock = tmp_path / "maven-lockfile.json"
    lock.write_text(json.dumps(MAVEN_LOCK), encoding="utf-8")
    res = analyse_maven(str(pom), str(lock))
    assert res["counts"] == {"matched": 1, "drifted": 0, "manifest_only": 1,
                             "lock_only": 1, "version_absent": 1}
    assert res["status"] == "measured"


def test_maven_unparseable_pom_one_error(tmp_path):
    pom = tmp_path / "pom.xml"
    pom.write_text("<broken", encoding="utf-8")
    res = analyse_maven(str(pom), str(tmp_path / "maven-lockfile.json"))
    assert res["status"] == "unmeasured" and "pom.xml" in res["reason"]


def test_gradle_lock_parses_config_and_empty(tmp_path):
    p = tmp_path / "gradle.lockfile"
    p.write_text(GRADLE_LOCK, encoding="utf-8")
    lock = parse_gradle_lock(str(p))
    assert lock[("org.slf4j", "slf4j-api")] == "2.0.7"
    assert len(lock) == 2                                     # empty= line and comments skipped


def test_gradle_drift_detected(tmp_path):
    root = tmp_path
    (root / "build.gradle").write_text(BUILD_GRADLE, encoding="utf-8")
    (root / "gradle.lockfile").write_text(GRADLE_LOCK, encoding="utf-8")
    res = analyse_gradle(str(root))
    assert res["counts"]["matched"] == 1                       # slf4j 2.0.7 both sides
    assert res["counts"]["drifted"] == 1                       # jackson 2.15.0 vs 2.13.0
    assert res["counts"]["manifest_only"] == 1                 # junit declared, not locked


def test_project_absent_ecosystems(tmp_path):
    res = analyse_project(str(tmp_path))
    assert all(e["status"] == "absent" for e in res["ecosystems"])
    assert res["drift_total"] == 0


def test_project_both_ecosystems(tmp_path):
    (tmp_path / "pom.xml").write_text(POM, encoding="utf-8")
    (tmp_path / "maven-lockfile.json").write_text(json.dumps(MAVEN_LOCK), encoding="utf-8")
    (tmp_path / "build.gradle").write_text(BUILD_GRADLE, encoding="utf-8")
    (tmp_path / "gradle.lockfile").write_text(GRADLE_LOCK, encoding="utf-8")
    res = analyse_project(str(tmp_path))
    assert res["drift_total"] == 5                             # maven 3 (manifest_only+junit, lock_only+stray, version_absent+guava) + gradle 2 (drifted+jackson, manifest_only+junit)
    assert any(e["ecosystem"] == "maven" and e["status"] == "measured" for e in res["ecosystems"])
    arts = write_report(res, str(tmp_path / "out"))
    md = open(arts[0], encoding="utf-8").read()
    assert "version_absent" in md and "수동 명령" in md


def test_cli_jvm_lock_drift(tmp_path):
    from bts_sbom_app.cli import main
    (tmp_path / "pom.xml").write_text(POM, encoding="utf-8")
    (tmp_path / "maven-lockfile.json").write_text(json.dumps(MAVEN_LOCK), encoding="utf-8")
    rc = main(["jvm-lock-drift", "--root-dir", str(tmp_path), "--out", str(tmp_path / "out"), "--json"])
    assert rc == 0 and os.path.isfile(tmp_path / "out" / "jvm_lock_drift.json")
