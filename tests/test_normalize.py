"""Parsing each sibling agent's JSON report into normalized findings."""

from __future__ import annotations

from normalize import from_dast_report, from_k8s_report, from_sast_report
from schemas import Severity

SAST = {
    "findings": [
        {
            "vulnerability": "SQL injection",
            "cwe_id": "CWE-89",
            "severity": "critical",
            "description": "raw query",
            "remediation": {
                "summary": "Parameterize.",
                "fix": "Bind params at db.py:42.",
                "references": ["https://cwe.mitre.org/data/definitions/89.html"],
            },
            "evidences": [{"code_file": "db.py", "line_range": "42-42"}],
        }
    ]
}

DAST = {
    "vulnerabilities": [
        {
            "name": "IDOR on training",
            "cwe_id": "CWE-639",
            "severity": "High",
            "description": "reads other users' data",
            "observation": "got user 2's notes",
            "remediation": "Enforce owner check.",
            "remediation_references": ["https://owasp.org/idor"],
            "evidences": [{"http_request": "GET /training/2 HTTP/1.1\nHost: x"}],
        }
    ]
}

K8S = {
    "findings": [
        {
            "title": "cluster-admin to group",
            "severity": "HIGH",
            "impact": "full compromise",
            "recommendation": "Remove binding.",
            "remediation_commands": ["kubectl delete clusterrolebinding x"],
            "references": ["https://kubernetes.io/docs/rbac"],
            "resource": {"kind": "ClusterRoleBinding", "name": "x"},
        }
    ]
}


class TestSast:
    def test_maps_fields(self):
        f = from_sast_report(SAST)[0]
        assert f.source == "sast"
        assert f.severity is Severity.CRITICAL
        assert "CWE-89" in f.title
        assert f.location == "db.py:42-42"
        assert "Parameterize" in f.remediation
        assert f.references == ["https://cwe.mitre.org/data/definitions/89.html"]

    def test_empty_and_junk(self):
        assert from_sast_report({}) == []
        assert from_sast_report({"findings": "nope"}) == []
        assert from_sast_report({"findings": ["str", 1]}) == []


class TestDast:
    def test_maps_fields(self):
        f = from_dast_report(DAST)[0]
        assert f.source == "dast"
        assert f.severity is Severity.HIGH
        assert f.location.startswith("GET /training/2")
        assert "owner check" in f.remediation
        assert f.references == ["https://owasp.org/idor"]

    def test_empty(self):
        assert from_dast_report({}) == []


class TestK8s:
    def test_maps_fields(self):
        f = from_k8s_report(K8S)[0]
        assert f.source == "k8s"
        assert f.severity is Severity.HIGH
        assert f.location == "ClusterRoleBinding/x"
        assert "kubectl delete" in f.remediation
        assert f.references == ["https://kubernetes.io/docs/rbac"]

    def test_empty(self):
        assert from_k8s_report({}) == []
