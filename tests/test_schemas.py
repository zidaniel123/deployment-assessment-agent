"""Normalized model behavior: severity mapping and result aggregation."""

from __future__ import annotations

import pytest

from schemas import (
    AssessmentResult,
    Finding,
    Severity,
    Submission,
    SystemType,
    normalize_severity,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("CRITICAL", Severity.CRITICAL),
        ("High", Severity.HIGH),
        ("info", Severity.INFORMATIONAL),
        ("informational", Severity.INFORMATIONAL),
        ("moderate", Severity.MEDIUM),
        ("", Severity.MEDIUM),
        (None, Severity.MEDIUM),
        ("nonsense", Severity.MEDIUM),
    ],
)
def test_normalize_severity(raw, expected):
    assert normalize_severity(raw) is expected


def _result(*severities: Severity) -> AssessmentResult:
    return AssessmentResult(
        submission=Submission(name="x", system_type=SystemType.CODE_REPO, target="/tmp/x"),
        engine="sast",
        findings=[Finding(title=f"f{i}", severity=s, source="sast") for i, s in enumerate(severities)],
    )


def test_severity_counts():
    result = _result(Severity.HIGH, Severity.HIGH, Severity.LOW)
    assert result.severity_counts() == {"high": 2, "low": 1}


def test_highest_severity_is_the_worst():
    result = _result(Severity.LOW, Severity.CRITICAL, Severity.MEDIUM)
    assert result.highest_severity() is Severity.CRITICAL


def test_highest_severity_none_when_empty():
    assert _result().highest_severity() is None


def test_sorted_findings_worst_first():
    result = _result(Severity.LOW, Severity.CRITICAL, Severity.MEDIUM)
    assert [f.severity for f in result.sorted_findings()] == [
        Severity.CRITICAL, Severity.MEDIUM, Severity.LOW
    ]
