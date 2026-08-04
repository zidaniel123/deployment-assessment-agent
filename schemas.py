"""Core data model shared across intake, assessment, and ticketing.

A newly deployed system is described by a ``Submission``. It is routed to an
assessor by ``system_type``. Every assessor, whatever engine it drives, returns
a list of normalized ``Finding`` objects, so the ticketing layer never has to
know which agent produced them.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class SystemType(StrEnum):
    """The kind of newly deployed system, which selects the assessor."""

    KUBERNETES = "kubernetes"      # a new workload / namespace / cluster
    WEB_APP = "web_app"            # a deployed web application (URL)
    CODE_REPO = "code_repo"        # source we control (local path)
    SAAS = "saas"                  # a purchased SaaS product
    BROWSER_EXTENSION = "browser_extension"
    MCP = "mcp"                    # a deployed MCP server
    OTHER = "other"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


# Rank for sorting and for deriving an overall/ticket priority. Lower is worse.
SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFORMATIONAL: 4,
}


def normalize_severity(raw: str | None) -> Severity:
    """Map an agent's severity string onto the shared enum.

    The three agents spell severity differently (``HIGH``, ``High``, ``info``),
    so normalize defensively and default unknown values to MEDIUM rather than
    dropping the finding's urgency on the floor.
    """
    text = (raw or "").strip().lower()
    aliases = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "moderate": Severity.MEDIUM,
        "low": Severity.LOW,
        "informational": Severity.INFORMATIONAL,
        "info": Severity.INFORMATIONAL,
        "none": Severity.INFORMATIONAL,
    }
    return aliases.get(text, Severity.MEDIUM)


class Submission(BaseModel):
    """A manual request to assess a newly deployed system."""

    name: str = Field(description="Human name of the system, e.g. 'billing-api'.")
    system_type: SystemType
    # What the assessor points at. Meaning depends on system_type: a URL for
    # WEB_APP, a local path for CODE_REPO, a kube-context for KUBERNETES, a
    # product/vendor name for SAAS.
    target: str
    owner: str = Field(default="", description="Team or person accountable for the fix.")
    environment: str = Field(default="production", description="prod/staging/etc.")
    notes: str = Field(default="", description="Free-text context for the assessor.")


class Finding(BaseModel):
    """A single normalized finding, engine-agnostic."""

    title: str
    severity: Severity
    source: str = Field(description="Which assessor/engine produced it, e.g. 'sast'.")
    description: str = ""
    location: str = Field(default="", description="File:line, endpoint, or resource.")
    remediation: str = ""
    references: list[str] = Field(default_factory=list)


class AssessmentResult(BaseModel):
    """The outcome of assessing one submission."""

    submission: Submission
    engine: str = Field(description="Assessor that ran, e.g. 'dast' or 'checklist'.")
    findings: list[Finding] = Field(default_factory=list)
    assessed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    report_path: str = Field(default="", description="Path to the engine's raw report, if any.")
    notes: str = Field(default="", description="Assessor notes, e.g. why it degraded to a checklist.")

    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
        return counts

    def highest_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return min((f.severity for f in self.findings), key=lambda s: SEVERITY_RANK[s])

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: SEVERITY_RANK[f.severity])
