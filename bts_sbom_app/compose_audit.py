"""Docker Compose image pinning audit (round 54 - the deployment-artifact side of the
Dockerfile checks AC-352/353 cover, a different artifact the spec does not audit, clean-room):
a compose.yaml / compose.yml services section (a small YAML subset parsed by indentation:
services at column 0, service names at 2, image/build keys at 4) is audited per service into
digest_pinned (image ends in @sha256:...), tag_pinned (an explicit non-latest tag), latest_tag
(the literal :latest suffix), unversioned (no tag at all - implicitly latest upstream), and
build_only (a build context without an image, nothing registry-pinned to judge). Unparsed
lines are counted as data rather than guessed. The audit observes pinning posture only -
deployment and redeployment are the operator's actions.
AC: BSA-AC-1569.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

_SERVICE_RE = re.compile(r"^(\s{2})([^\s#][^:]*):\s*$")
_KEY_RE = re.compile(r"^(\s{4})(image|build):\s*(.*)$")
_CLASSES = ("digest_pinned", "tag_pinned", "latest_tag", "unversioned", "build_only")


def _classify(image: str) -> Optional[str]:
    image = image.strip().strip('"')
    if not image:
        return None
    if "@sha256:" in image:
        return "digest_pinned"
    if ":" in image.split("/")[-1]:
        tag = image.split("/")[-1].rsplit(":", 1)[1]
        return "latest_tag" if tag == "latest" else "tag_pinned"
    return "unversioned"


def parse_compose(path: str) -> Optional[Dict[str, Any]]:
    """{service: {image, build}} from a compose file; None when the file is absent.
    Lines the indentation rules cannot read are counted under __unparsed__."""
    if not os.path.isfile(path):
        return None
    out: Dict[str, Any] = {}
    section = None
    current: Optional[str] = None
    unparsed = 0
    for raw in open(path, encoding="utf-8", errors="replace"):
        line = raw.rstrip("\n")
        if not line.strip() or line.strip().startswith("#"):
            continue
        if re.match(r"^\S", line):
            section = "services" if line.strip() == "services:" else None
            current = None
            continue
        sm = _SERVICE_RE.match(line)
        if sm and section == "services":
            current = sm.group(2).strip()
            out[current] = {"image": "", "build": ""}
            continue
        km = _KEY_RE.match(line)
        if km and section == "services" and current:
            out[current][km.group(2)] = km.group(3).strip().strip('"')
            continue
        if line[:1] in (" ", "\t"):
            unparsed += 1                                  # indented but unattributable = visible data
    if unparsed:
        out["__unparsed__"] = str(unparsed)
    return out or None


def audit(root: str) -> Dict[str, Any]:
    """Audit image pinning posture across a compose file's services."""
    for name in ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"):
        path = os.path.join(root, name)
        if os.path.isfile(path):
            break
    else:
        return {"status": "absent", "reason": "no compose file in this tree"}
    parsed = parse_compose(path)
    if parsed is None:
        return {"status": "unmeasured", "reason": "%s unreadable - one clean error" % os.path.basename(path)}
    unparsed = int(parsed.pop("__unparsed__", "0"))
    rows: List[Dict[str, Any]] = []
    counts = {c: 0 for c in _CLASSES}
    for svc in sorted(parsed):
        info = parsed[svc]
        image = info.get("image", "")
        if image:
            cls = _classify(image)
            if cls is None:
                counts["unparsed"] = counts.get("unparsed", 0) + 1
                rows.append({"service": svc, "image": image, "cls": "unparsed"})
                continue
            counts[cls] += 1
            rows.append({"service": svc, "image": image, "cls": cls})
        elif info.get("build"):
            counts["build_only"] += 1
            rows.append({"service": svc, "image": "(build: %s)" % info["build"], "cls": "build_only"})
        else:
            counts["unparsed"] = counts.get("unparsed", 0) + 1
            rows.append({"service": svc, "image": "?", "cls": "unparsed"})
    return {"status": "measured", "file": os.path.basename(path), "service_count": len(parsed),
            "counts": counts, "rows": rows, "unparsed_lines": unparsed,
            "note": "감사는 고정 자세의 관측이지 재배포 명령이 아니다 - 실행은 운영자가 한다. unversioned는 "
                    "업스트림에서 암묵 latest라는 뜻이며 latest_tag보다 못하다는 뜻은 아니다 - 둘 다 고정이 "
                    "없는 상태로 사람이 판단한다."}


def render_md(res: Dict[str, Any]) -> str:
    if res["status"] == "absent":
        return "# Compose 이미지 고정 감사\n\n- %s\n" % res["reason"]
    if res["status"] == "unmeasured":
        return "# Compose 이미지 고정 감사\n\n- 측정 불가: %s\n" % res["reason"]
    c = res["counts"]
    lines = ["# Compose 이미지 고정 감사 [O]", ""]
    lines += ["- %s: 서비스 %d개 → digest_pinned %d · tag_pinned %d · latest_tag %d · unversioned %d · build_only %d" % (
        res["file"], res["service_count"], c.get("digest_pinned", 0), c.get("tag_pinned", 0),
        c.get("latest_tag", 0), c.get("unversioned", 0), c.get("build_only", 0))]
    lines += ["", "| 서비스 | 이미지 | 분류 |", "|---|---|---|"]
    lines += ["| %s | %s | %s |" % (r["service"], r["image"], r["cls"]) for r in res["rows"][:20]]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "compose_audit.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "compose_audit.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
