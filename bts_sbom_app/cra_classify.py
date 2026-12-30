"""CRA product classification (round 57 - the classification finder the CRA portals offer,
clean-room over Regulation (EU) 2024/2847's Annex III Class I and Class II and Annex IV
catalogue, stated as an informational heuristic and not legal advice): a product profile
(name, keywords, description) is matched case-insensitively against the catalogue's keyword
patterns per class - critical for Annex IV products (hardware security boxes, smart meter
gateways, smartcards, secure elements) and Annex III Class II (firewalls, IDS/IPS,
hypervisors, container runtimes, tamper-resistant chips), important for Annex III Class I
(identity/PAM, browsers, password managers, anti-malware, VPN, network management, SIEM, boot
managers, PKI, network interfaces, operating systems, routers/modems/switches, security
chips, smart-home products, connected toys, health/children wearables), and basic by default
when nothing matches. Critical wins over important; every verdict cites the matched catalogue
entries and the conformity path (basic: internal control Module A; important: harmonised
standards or notified body; critical: mandatory European cybersecurity certification). The
catalogue FOLLOWS THE FETCHED PORTAL'S GROUPING which places routers, operating systems and
security microprocessors under Class I - the regulation text itself lists them under Class
II, and the manufacturer's declaration decides between the two readings. The classification
is the MANUFACTURER'S DECLARATION - this tool proposes, the operator decides, and the
disclaimer says so.
AC: BSA-AC-1572.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

# Regulation (EU) 2024/2847 catalogue - keyword patterns per class (case-insensitive substrings)
_CLASS_II_CRITICAL = [
    ("firewall", "firewalls and intrusion detection/prevention systems"),
    ("intrusion detection", "firewalls and intrusion detection/prevention systems"),
    ("intrusion prevention", "firewalls and intrusion detection/prevention systems"),
    ("ids", "intrusion detection systems"),
    ("ips", "intrusion prevention systems"),
    ("hypervisor", "hypervisors supporting virtualised OS execution"),
    ("container runtime", "container runtime systems"),
    ("tamper-resistant", "tamper-resistant microprocessors/microcontrollers"),
    ("hardware security module", "hardware devices with security boxes"),
    ("hsm", "hardware security modules"),
    ("smart meter gateway", "smart meter gateways (Directive (EU) 2019/944)"),
    ("smartcard", "smartcards or similar devices"),
    ("smart card", "smartcards or similar devices"),
    ("secure element", "secure elements"),
]
_CLASS_I_IMPORTANT = [
    ("privileged access management", "identity management and privileged access management"),
    ("identity management", "identity management systems"),
    ("access control reader", "authentication and access control readers"),
    ("biometric reader", "biometric readers"),
    ("browser", "browsers (standalone and embedded)"),
    ("password manager", "password managers"),
    ("anti-malware", "anti-malware software"),
    ("antivirus", "anti-malware software"),
    ("vpn", "VPN products"),
    ("network management", "network management systems"),
    ("siem", "SIEM systems"),
    ("boot manager", "boot managers"),
    ("public key infrastructure", "PKI and digital certificate issuance software"),
    ("pki", "PKI and digital certificate issuance software"),
    ("certificate authority", "PKI and digital certificate issuance software"),
    ("network interface", "physical and virtual network interfaces"),
    ("operating system", "operating systems"),
    ("router", "routers, internet-connected modems and switches"),
    ("modem", "routers, internet-connected modems and switches"),
    ("switch", "routers, internet-connected modems and switches"),
    ("microprocessor", "microprocessors with security-related functionalities"),
    ("microcontroller", "microcontrollers with security-related functionalities"),
    ("asic", "ASICs and FPGAs with security-related functionalities"),
    ("fpga", "ASICs and FPGAs with security-related functionalities"),
    ("smart home assistant", "smart home general purpose virtual assistants"),
    ("smart door lock", "smart door locks"),
    ("smart camera", "security cameras"),
    ("baby monitor", "baby monitors"),
    ("alarm system", "alarm systems"),
    ("connected toy", "internet-connected toys"),
    ("wearable", "personal wearables with health-monitoring purposes or for children"),
]

_PATH = {
    "critical": "mandatory European cybersecurity certification (Art. 32(4))",
    "important": "harmonised standards or notified body (Art. 32(2)-(3))",
    "basic": "internal control - Module A self-assessment (Art. 32(1))",
}


def _hit(profile: str, patterns: List[Tuple[str, str]]) -> List[Dict[str, str]]:
    text = profile.lower()
    hits = []
    for pattern, category in patterns:
        if pattern in text:
            hits.append({"pattern": pattern, "category": category})
    return hits


def classify(profile: Dict[str, Any]) -> Dict[str, Any]:
    """Classify a product profile into basic/important/critical with cited catalogue hits."""
    name = str(profile.get("name") or "unnamed product")
    keywords = str(profile.get("keywords") or "")
    description = str(profile.get("description") or "")
    text = " ".join([name, keywords, description]).strip()
    crit_hits = _hit(text, _CLASS_II_CRITICAL)
    imp_hits = _hit(text, _CLASS_I_IMPORTANT)
    if crit_hits:
        verdict = "critical"
        matched = crit_hits
    elif imp_hits:
        verdict = "important"
        matched = imp_hits
    else:
        verdict = "basic"
        matched = []
    return {"name": name, "verdict": verdict,
            "matched": matched,
            "conformity_path": _PATH[verdict],
            "ce_marking": True,
            "note": "본 분류는 Annex III Class I/II와 Annex IV 카탈로그 키워드에 대한 정보 제공 "
                    "휴리스틱이지 법적 분류가 아니다 - 최종 분류는 제조자의 선언이며 중복 해당 시 더 "
                    "엄격한 등급을 적용한다(Art. 6-7). basic은 카탈로그 미적중 시의 기본값이다."}


def render_md(res: Dict[str, Any]) -> str:
    lines = ["# CRA 제품 분류 [O]", ""]
    lines += ["- 제품: %s" % res["name"]]
    lines += ["- 판정: **%s**" % res["verdict"].upper()]
    lines += ["- 적합성 경로: %s" % res["conformity_path"]]
    lines += ["- CE 마킹 대상: 예"]
    if res["matched"]:
        lines += ["", "| 매칭 패턴 | 카탈로그 항목 |", "|---|---|"]
        lines += ["| %s | %s |" % (h["pattern"], h["category"]) for h in res["matched"][:15]]
    else:
        lines += ["", "- 카탈로그 적중 없음 - 기본 등급 적용 [O]"]
    lines += ["", res["note"]]
    return "\n".join(lines) + "\n"


def write_report(res: Dict[str, Any], out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)

    def _w(p: str, text: str) -> None:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    p1 = os.path.join(out_dir, "cra_classification.md")
    _w(p1, render_md(res))
    p2 = os.path.join(out_dir, "cra_classification.json")
    _w(p2, json.dumps(res, ensure_ascii=False, indent=1))
    return [p1, p2]
