#!/usr/bin/env python3
"""Valkey & Redis Guard — Zero-Dependency valkey.conf / redis.conf Security & Memory Auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List


SEVERITY_PENALTY = {
    "CRITICAL": 20,
    "HIGH": 15,
    "MEDIUM": 10,
    "LOW": 5,
}

WEAK_PASSWORDS = {"password", "changeme", "redis", "valkey", "admin", "123456", "12345678", "secret", "test"}


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    remediation: str


def parse_directives(conf: str) -> List[List[str]]:
    directives: List[List[str]] = []
    for raw in conf.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        tokens = re.findall(r'"[^"]*"|\'[^\']*\'|\S+', line)
        if tokens:
            directives.append([t.strip("\"'") for t in tokens])
    return directives


def audit_valkey_conf(conf: str) -> Dict[str, Any]:
    rows = parse_directives(conf)
    findings: List[Finding] = []

    bind_vals: List[str] = []
    protected_mode = "yes"
    requirepass = ""
    aclfile = ""
    users: List[List[str]] = []
    renamed_cmds: Dict[str, str] = {}
    maxmemory = ""
    maxmemory_policy = ""
    port = "6379"
    tls_port = ""

    for row in rows:
        key = row[0].lower()
        args = row[1:]
        if key == "bind":
            bind_vals.extend(args)
        elif key == "protected-mode" and args:
            protected_mode = args[0].lower()
        elif key == "requirepass" and args:
            requirepass = args[0]
        elif key == "aclfile" and args:
            aclfile = args[0]
        elif key == "user" and args:
            users.append(args)
        elif key == "rename-command" and len(args) >= 2:
            renamed_cmds[args[0].upper()] = args[1]
        elif key == "maxmemory" and args:
            maxmemory = args[0]
        elif key == "maxmemory-policy" and args:
            maxmemory_policy = args[0].lower()
        elif key == "port" and args:
            port = args[0]
        elif key == "tls-port" and args:
            tls_port = args[0]

    # VAL-001: Wildcard bind
    if any(b in {"0.0.0.0", "*", "::", "-::"} for b in bind_vals):
        findings.append(
            Finding(
                rule_id="VAL-001",
                severity="CRITICAL",
                category="Network Exposure",
                message=f"Wildcard network bind detected ({' '.join(bind_vals)}), exposing Valkey/Redis to all interfaces.",
                remediation="Bind explicitly to loopback or private VPC IP (e.g., 'bind 127.0.0.1 10.0.1.15').",
            )
        )

    # VAL-002: protected-mode no
    if protected_mode == "no":
        findings.append(
            Finding(
                rule_id="VAL-002",
                severity="CRITICAL",
                category="Network Safety Net",
                message="'protected-mode no' disables the built-in unauthenticated external connection safeguard.",
                remediation="Keep 'protected-mode yes' enabled.",
            )
        )

    # VAL-003: Missing authentication
    has_acl_auth = bool(aclfile) or any(
        len(u) >= 2 and u[0] != "default" and "on" in u and any(tok.startswith((">", "#")) for tok in u)
        for u in users
    )
    if not requirepass and not has_acl_auth:
        findings.append(
            Finding(
                rule_id="VAL-003",
                severity="CRITICAL",
                category="Authentication",
                message="No authentication configured (missing requirepass, aclfile, or authenticated ACL users).",
                remediation="Disable default user ('user default off') and configure least-privilege ACL users or aclfile.",
            )
        )

    # VAL-004: Weak requirepass or default nopass
    default_nopass = any(u[0] == "default" and "nopass" in u and "off" not in u for u in users)
    weak_pass = bool(requirepass and (len(requirepass) < 16 or requirepass.lower() in WEAK_PASSWORDS))
    if default_nopass or weak_pass:
        reasons = []
        if default_nopass:
            reasons.append("active 'user default' with 'nopass'")
        if weak_pass:
            reasons.append(f"weak requirepass (length={len(requirepass)} < 16)")
        findings.append(
            Finding(
                rule_id="VAL-004",
                severity="HIGH",
                category="Credential Strength",
                message="Weak authentication policy: " + " and ".join(reasons) + ".",
                remediation="Use 24+ char random passwords (or SHA-256 '#hash' ACLs) and set 'user default off'.",
            )
        )

    # VAL-005: Dangerous commands unguarded
    has_acl_no_dangerous = any("-@dangerous" in u for u in users)
    has_renamed_dangerous = ("FLUSHALL" in renamed_cmds and "CONFIG" in renamed_cmds)
    if not has_acl_no_dangerous and not has_renamed_dangerous:
        findings.append(
            Finding(
                rule_id="VAL-005",
                severity="HIGH",
                category="Command Hardening",
                message="Dangerous admin commands (FLUSHALL, CONFIG) are neither blocked by ACL '-@dangerous' nor disabled via rename-command.",
                remediation="Restrict application ACL users with '-@dangerous' or disable FLUSHALL/FLUSHDB/CONFIG via rename-command.",
            )
        )

    # VAL-006: Missing or 0 maxmemory
    if not maxmemory or maxmemory == "0":
        findings.append(
            Finding(
                rule_id="VAL-006",
                severity="HIGH",
                category="Memory Safety",
                message="Missing or unbounded 'maxmemory' (0 allows unbounded RAM growth and host OOMKills).",
                remediation="Set an explicit memory cap (e.g., 'maxmemory 4gb' at ~75% of container/host RAM).",
            )
        )

    # VAL-007: Missing maxmemory-policy or noeviction
    if not maxmemory_policy or maxmemory_policy == "noeviction":
        findings.append(
            Finding(
                rule_id="VAL-007",
                severity="MEDIUM",
                category="Eviction Policy",
                message=f"Eviction policy is '{maxmemory_policy or 'unset'}' (cache writes will fail with OOM errors at maxmemory).",
                remediation="Configure an eviction policy such as 'maxmemory-policy allkeys-lru' or 'volatile-lfu' for cache workloads.",
            )
        )

    # VAL-008: Plaintext port without TLS
    if port != "0" and (not tls_port or tls_port == "0"):
        findings.append(
            Finding(
                rule_id="VAL-008",
                severity="MEDIUM",
                category="Transport Encryption",
                message=f"Plaintext port ({port}) is enabled without 'tls-port' encryption.",
                remediation="Enable TLS ('port 0', 'tls-port 6379', 'tls-cert-file', 'tls-key-file', 'tls-ca-cert-file').",
            )
        )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "HARDENED"
    elif score >= 50:
        grade = "NEEDS_HARDENING"
    else:
        grade = "EXPOSED"

    return {
        "directiveCount": len(rows),
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valkey & Redis Guard — valkey.conf / redis.conf Security & Memory Auditor"
    )
    parser.add_argument("conf_file", help="Path to valkey.conf or redis.conf")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    path = Path(args.conf_file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2

    report = audit_valkey_conf(path.read_text(encoding="utf-8-sig"))
    report["file"] = str(path)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Valkey & Redis Guard — {path.name}")
        print(f"Directives: {report['directiveCount']} | Score: {report['score']}/100 ({report['grade']}) | Findings: {report['findingCount']}")
        if not report["findings"]:
            print("PASS: Valkey/Redis configuration satisfies all 8 security & memory checks.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
