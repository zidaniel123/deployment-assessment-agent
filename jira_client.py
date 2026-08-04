"""Jira ticketing: one summary ticket per assessment.

The ticket is built from an ``AssessmentResult`` and filed through a client
behind a small interface. The default client is **dry-run**: it renders the
exact ticket it would create and writes it to disk, so the pipeline runs end to
end with no Jira credentials and nothing is created by surprise. The HTTP client
is enabled explicitly via environment variables.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Protocol

import httpx
from loguru import logger

from schemas import AssessmentResult, Severity

# Jira priority names vary per project; this maps our severities to the common
# default scheme. Override via JIRA_PRIORITY_<SEVERITY> if a project differs.
_DEFAULT_PRIORITY = {
    Severity.CRITICAL: "Highest",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
    Severity.INFORMATIONAL: "Lowest",
}


class TicketResult:
    """Outcome of filing a ticket."""

    def __init__(self, key: str, url: str, dry_run: bool, body_path: str = "") -> None:
        self.key = key
        self.url = url
        self.dry_run = dry_run
        self.body_path = body_path


def _priority_for(severity: Severity | None) -> str:
    if severity is None:
        return "Low"
    env = os.getenv(f"JIRA_PRIORITY_{severity.name}")
    return env or _DEFAULT_PRIORITY[severity]


def build_ticket(result: AssessmentResult) -> tuple[str, str, str]:
    """Return (summary, description, priority) for the assessment's ticket."""
    sub = result.submission
    highest = result.highest_severity()
    counts = result.severity_counts()
    count_str = ", ".join(f"{sev}: {n}" for sev, n in counts.items()) or "no findings"

    summary = f"[Security assessment] {sub.name} ({sub.system_type.value}) — {count_str}"

    lines = [
        f"Assessment of newly deployed system *{sub.name}*.",
        "",
        f"- System type: {sub.system_type.value}",
        f"- Target: {sub.target}",
        f"- Environment: {sub.environment}",
        f"- Owner: {sub.owner or 'unassigned'}",
        f"- Engine: {result.engine}",
        f"- Assessed at: {result.assessed_at.isoformat()}",
        f"- Findings: {len(result.findings)} ({count_str})",
        "",
    ]
    if result.notes:
        lines.extend([f"_{result.notes}_", ""])

    lines.append("h3. Findings")
    if not result.findings:
        lines.append("No findings.")
    for index, finding in enumerate(result.sorted_findings(), 1):
        lines.append(f"*{index}. [{finding.severity.value.upper()}] {finding.title}* ({finding.source})")
        if finding.location:
            lines.append(f"- Location: {{{{{finding.location}}}}}")
        if finding.description:
            lines.append(f"- {finding.description}")
        if finding.remediation:
            lines.append(f"- Remediation: {finding.remediation}")
        for ref in finding.references:
            lines.append(f"- Ref: {ref}")
        lines.append("")

    return summary, "\n".join(lines).rstrip() + "\n", _priority_for(highest)


class JiraClient(Protocol):
    def create_issue(self, result: AssessmentResult) -> TicketResult: ...


class DryRunJiraClient:
    """Renders the ticket and writes it to disk instead of calling Jira."""

    def __init__(self, output_dir: Path) -> None:
        self._output_dir = output_dir

    def create_issue(self, result: AssessmentResult) -> TicketResult:
        summary, description, priority = build_ticket(result)
        self._output_dir.mkdir(parents=True, exist_ok=True)
        slug = "".join(c if c.isalnum() else "-" for c in result.submission.name).strip("-").lower()
        body_path = self._output_dir / f"jira-ticket-{slug or 'assessment'}.txt"
        body_path.write_text(
            f"SUMMARY: {summary}\nPRIORITY: {priority}\n\n{description}", encoding="utf-8"
        )
        logger.info(f"[dry-run] ticket NOT created; rendered to {body_path}")
        return TicketResult(key="DRY-RUN", url=str(body_path), dry_run=True, body_path=str(body_path))


class HttpJiraClient:
    """Files a real Jira issue via the REST API.

    Enabled only when JIRA_BASE_URL, JIRA_EMAIL, JIRA_API_TOKEN, and
    JIRA_PROJECT_KEY are all set.
    """

    def __init__(self, base_url: str, email: str, token: str, project_key: str,
                 issue_type: str = "Task") -> None:
        self._base_url = base_url.rstrip("/")
        self._auth = (email, token)
        self._project_key = project_key
        self._issue_type = issue_type

    def create_issue(self, result: AssessmentResult) -> TicketResult:
        summary, description, priority = build_ticket(result)
        payload = {
            "fields": {
                "project": {"key": self._project_key},
                "summary": summary,
                "description": description,
                "issuetype": {"name": self._issue_type},
                "priority": {"name": priority},
            }
        }
        resp = httpx.post(
            f"{self._base_url}/rest/api/2/issue",
            json=payload,
            auth=self._auth,
            timeout=30.0,
        )
        if resp.status_code >= 300:
            raise RuntimeError(f"Jira create failed ({resp.status_code}): {resp.text[:400]}")
        data = resp.json()
        key = data.get("key", "UNKNOWN")
        return TicketResult(key=key, url=f"{self._base_url}/browse/{key}", dry_run=False)


def client_from_env(output_dir: Path) -> JiraClient:
    """Build an HTTP client if fully configured, else the dry-run client.

    Set JIRA_LIVE=1 to require the HTTP client (fail loudly if not configured),
    rather than silently falling back to dry-run.
    """
    base = os.getenv("JIRA_BASE_URL")
    email = os.getenv("JIRA_EMAIL")
    token = os.getenv("JIRA_API_TOKEN")
    project = os.getenv("JIRA_PROJECT_KEY")
    live_required = os.getenv("JIRA_LIVE", "").strip().lower() in {"1", "true", "yes", "on"}

    if base and email and token and project:
        issue_type = os.getenv("JIRA_ISSUE_TYPE", "Task")
        logger.info(f"Jira HTTP client configured for project {project}")
        return HttpJiraClient(base, email, token, project, issue_type)

    if live_required:
        raise SystemExit(
            "JIRA_LIVE is set but Jira is not fully configured. Set JIRA_BASE_URL, "
            "JIRA_EMAIL, JIRA_API_TOKEN, and JIRA_PROJECT_KEY."
        )
    logger.info("Jira not configured; using dry-run client (no ticket will be created).")
    return DryRunJiraClient(output_dir)


def _dump_result_json(result: AssessmentResult, output_dir: Path) -> Path:
    path = output_dir / "assessment.json"
    output_dir.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result.model_dump(mode="json"), indent=2), encoding="utf-8")
    return path
