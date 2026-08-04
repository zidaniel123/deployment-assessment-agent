"""Parse each sibling agent's JSON report into normalized ``Finding`` objects.

Every agent spells its report differently. These functions know each shape and
flatten it to the shared model so the rest of the pipeline is engine-agnostic.
All of them are defensive: a report is model-generated, so missing or
wrong-typed keys must degrade to a sensible default, never raise.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from schemas import Finding, normalize_severity


def _s(value: Any, fallback: str = "") -> str:
    if value is None:
        return fallback
    text = str(value).strip()
    return text or fallback


def _refs(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [_s(item) for item in value if _s(item)]


def from_sast_report(data: dict[str, Any]) -> list[Finding]:
    """sast-agent ``{run_id}.json``: top-level ``findings`` list."""
    findings: list[Finding] = []
    for raw in data.get("findings", []) if isinstance(data.get("findings"), list) else []:
        if not isinstance(raw, dict):
            continue
        location = ""
        evidences = raw.get("evidences")
        if isinstance(evidences, list) and evidences and isinstance(evidences[0], dict):
            ev = evidences[0]
            location = _s(ev.get("code_file") or ev.get("path"))
            line_range = _s(ev.get("line_range"))
            if location and line_range:
                location = f"{location}:{line_range}"
        remediation = ""
        references: list[str] = []
        rem = raw.get("remediation")
        if isinstance(rem, dict):
            remediation = " ".join(p for p in (_s(rem.get("summary")), _s(rem.get("fix"))) if p)
            references = _refs(rem.get("references"))
        cwe = _s(raw.get("cwe_id"))
        title = _s(raw.get("vulnerability"), "Untitled finding")
        findings.append(Finding(
            title=f"{title} ({cwe})" if cwe else title,
            severity=normalize_severity(raw.get("severity")),
            source="sast",
            description=_s(raw.get("description")),
            location=location,
            remediation=remediation,
            references=references,
        ))
    return findings


def from_dast_report(data: dict[str, Any]) -> list[Finding]:
    """dast-agent ``pentest_results.json``: top-level ``vulnerabilities`` list."""
    findings: list[Finding] = []
    vulns = data.get("vulnerabilities")
    for raw in vulns if isinstance(vulns, list) else []:
        if not isinstance(raw, dict):
            continue
        cwe = _s(raw.get("cwe_id"))
        title = _s(raw.get("name"), "Untitled finding")
        location = ""
        evidences = raw.get("evidences")
        if isinstance(evidences, list) and evidences and isinstance(evidences[0], dict):
            # The first line of the HTTP request is the most useful locator.
            request = _s(evidences[0].get("http_request"))
            location = request.splitlines()[0] if request else ""
        findings.append(Finding(
            title=f"{title} ({cwe})" if cwe else title,
            severity=normalize_severity(raw.get("severity")),
            source="dast",
            description=" ".join(p for p in (_s(raw.get("description")), _s(raw.get("observation"))) if p),
            location=location,
            remediation=_s(raw.get("remediation")),
            references=_refs(raw.get("remediation_references")),
        ))
    return findings


def from_k8s_report(data: dict[str, Any]) -> list[Finding]:
    """kubernetes-audit-agent ``kubernetes-audit-report.json``: ``findings`` list."""
    findings: list[Finding] = []
    for raw in data.get("findings", []) if isinstance(data.get("findings"), list) else []:
        if not isinstance(raw, dict):
            continue
        resource = raw.get("resource")
        location = ""
        if isinstance(resource, dict):
            kind = _s(resource.get("kind"))
            name = _s(resource.get("name"))
            namespace = _s(resource.get("namespace"))
            display = "/".join(p for p in (kind, namespace, name) if p)
            location = display
        remediation = _s(raw.get("recommendation"))
        commands = raw.get("remediation_commands")
        if isinstance(commands, list) and commands:
            joined = "; ".join(_s(c) for c in commands if _s(c))
            if joined:
                remediation = f"{remediation} Apply: {joined}".strip()
        findings.append(Finding(
            title=_s(raw.get("title"), "Untitled finding"),
            severity=normalize_severity(str(raw.get("severity"))),
            source="k8s",
            description=_s(raw.get("impact")),
            location=location,
            remediation=remediation,
            references=_refs(raw.get("references")),
        ))
    return findings


def load_json(path: str | Path) -> dict[str, Any]:
    """Read a report file as JSON, returning ``{}`` on any problem."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
