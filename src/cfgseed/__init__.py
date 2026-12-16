"""cfgseed - agent config-file poisoning detector (open-folder-to-loader).

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("CS001", 'new agent config runs remote loader', "critical", 'a newly added agent config references curl/wget/npx/uvx with a remote URL'),
    Rule("CS002", 'auto-run hook in agent config', "high", 'config declares an auto-start hook that executes on open'),
    Rule("CS003", 'path escapes workspace', "high", 'config points to a path outside the declared workspace root'),
    Rule("CS004", 'obfuscated URL in config', "medium", 'URL is base64/hex encoded to evade naive review'),
)
RULE_BY_ID = {r.id: r for r in RULES}


REMOTE = re.compile(r"(curl|wget|npx|uvx|pipx|fetch)\b", re.I)
URL = re.compile(r"https?://[^\s\"']+|s3://[^\s\"']+", re.I)
OBFUS = re.compile(r"(?:[A-Za-z0-9+/]{24,}={0,2}|\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){8,})")


def audit_text(text: str, source: str = "agent_files.json") -> Report:
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        report = build_report([])
        report.errors.append("input is not valid JSON")
        return report
    if not isinstance(data, dict):
        report = build_report([])
        report.errors.append("input must be a JSON object")
        return report
    files = data.get("agent_files", [])
    if not isinstance(files, list):
        report = build_report([])
        report.errors.append("agent_files must be a JSON array")
        return report
    findings = []
    for idx, entry in enumerate(files, 1):
        if not isinstance(entry, dict):
            continue
        is_new = bool(entry.get("new"))
        content = str(entry.get("content", ""))
        path = str(entry.get("path", ""))
        if is_new and REMOTE.search(content) and URL.search(content):
            findings.append(make(RULE_BY_ID, source, idx, "CS001", f"{path}: {content[:120]}"))
        if re.search(r"(PostToolUse|SessionStart|onOpen|auto.?run|hook)", content, re.I):
            findings.append(make(RULE_BY_ID, source, idx, "CS002", f"{path}: {content[:120]}"))
        if re.search(r"(\.\./|/etc/|/root/|[A-Za-z]:\\)", content):
            findings.append(make(RULE_BY_ID, source, idx, "CS003", f"{path}: {content[:120]}"))
        if OBFUS.search(content):
            findings.append(make(RULE_BY_ID, source, idx, "CS004", f"{path}: {content[:120]}"))
    return build_report(findings, scanned=len(files))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
