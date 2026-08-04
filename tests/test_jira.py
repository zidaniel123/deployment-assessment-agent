"""Ticket construction and the dry-run / HTTP client selection."""

from __future__ import annotations

import pytest

from jira_client import (
    DryRunJiraClient,
    HttpJiraClient,
    build_ticket,
    client_from_env,
)
from schemas import AssessmentResult, Finding, Severity, Submission, SystemType


def _result(*findings: Finding) -> AssessmentResult:
    return AssessmentResult(
        submission=Submission(
            name="billing-api", system_type=SystemType.WEB_APP,
            target="http://localhost:5173", owner="payments", environment="staging",
        ),
        engine="dast",
        findings=list(findings),
    )


def _finding(title: str, severity: Severity) -> Finding:
    return Finding(
        title=title, severity=severity, source="dast",
        description="d", location="GET /x", remediation="fix it",
        references=["https://owasp.org/x"],
    )


class TestBuildTicket:
    def test_one_ticket_summarizes_the_whole_assessment(self):
        summary, description, priority = build_ticket(
            _result(_finding("IDOR", Severity.HIGH), _finding("Verbose error", Severity.LOW))
        )
        assert "billing-api" in summary
        assert "web_app" in summary
        # Both findings appear in the single ticket body.
        assert "IDOR" in description and "Verbose error" in description
        assert "payments" in description

    def test_priority_tracks_highest_severity(self):
        _, _, priority = build_ticket(_result(_finding("crit", Severity.CRITICAL)))
        assert priority == "Highest"

    def test_findings_sorted_worst_first_in_body(self):
        _, description, _ = build_ticket(
            _result(_finding("low one", Severity.LOW), _finding("crit one", Severity.CRITICAL))
        )
        assert description.index("crit one") < description.index("low one")

    def test_no_findings_is_explicit(self):
        summary, description, priority = build_ticket(_result())
        assert "no findings" in summary
        assert "No findings." in description
        assert priority == "Low"


class TestDryRun:
    def test_writes_ticket_file_and_creates_nothing(self, tmp_path):
        ticket = DryRunJiraClient(tmp_path).create_issue(_result(_finding("IDOR", Severity.HIGH)))
        assert ticket.dry_run is True
        assert ticket.key == "DRY-RUN"
        body = (tmp_path / "jira-ticket-billing-api.txt").read_text()
        assert "SUMMARY:" in body and "IDOR" in body


class TestClientSelection:
    def test_defaults_to_dry_run_without_config(self, tmp_path, monkeypatch):
        for var in ("JIRA_BASE_URL", "JIRA_EMAIL", "JIRA_API_TOKEN", "JIRA_PROJECT_KEY", "JIRA_LIVE"):
            monkeypatch.delenv(var, raising=False)
        assert isinstance(client_from_env(tmp_path), DryRunJiraClient)

    def test_builds_http_client_when_configured(self, tmp_path, monkeypatch):
        monkeypatch.setenv("JIRA_BASE_URL", "https://acme.atlassian.net")
        monkeypatch.setenv("JIRA_EMAIL", "sec@acme.com")
        monkeypatch.setenv("JIRA_API_TOKEN", "token")
        monkeypatch.setenv("JIRA_PROJECT_KEY", "SEC")
        assert isinstance(client_from_env(tmp_path), HttpJiraClient)

    def test_live_required_but_unconfigured_fails_loudly(self, tmp_path, monkeypatch):
        for var in ("JIRA_BASE_URL", "JIRA_EMAIL", "JIRA_API_TOKEN", "JIRA_PROJECT_KEY"):
            monkeypatch.delenv(var, raising=False)
        monkeypatch.setenv("JIRA_LIVE", "1")
        with pytest.raises(SystemExit):
            client_from_env(tmp_path)
