"""Assessor wiring: subprocess orchestration (mocked), checklist, routing."""

from __future__ import annotations

import json

import pytest

from assessors import (
    AssessorError,
    ChecklistAssessor,
    CommandResult,
    SubprocessAgentAssessor,
    _extract_report,
    dast_assessor,
    k8s_assessor,
    sast_assessor,
)
from router import assessor_for
from schemas import Submission, SystemType


def test_extract_report_from_mixed_stdout():
    # kubernetes-audit streams event lines then prints the report last.
    stdout = (
        '{"type":"agent_active","agent":"rbac"}\n'
        '{"type":"skill_loaded"}\n'
        '{\n  "cluster": {"context":"kind"},\n  "findings": [{"title":"x"}]\n}\n'
    )
    report = _extract_report(stdout)
    assert report.get("findings") == [{"title": "x"}]


def test_extract_report_absent():
    assert _extract_report("no json here") == {}


class TestSubprocessAssessor:
    def _sast_with_fake_report(self, tmp_path, report: dict, returncode: int = 0):
        # A fake runner that writes the report file sast would write, then returns.
        def runner(argv, cwd):
            # locate() reads output_dir/<run-id>.json; run-id derives from name "web".
            (tmp_path / "web.json").write_text(json.dumps(report), encoding="utf-8")
            return CommandResult(returncode, "ok", "")

        assessor = sast_assessor(runner=runner)
        # Point at an existing dir so the existence check passes.
        assessor.agent_dir = tmp_path
        return assessor

    def test_runs_engine_and_normalizes(self, tmp_path):
        report = {"findings": [{"vulnerability": "XSS", "severity": "high", "cwe_id": "CWE-79"}]}
        assessor = self._sast_with_fake_report(tmp_path, report)
        sub = Submission(name="web", system_type=SystemType.CODE_REPO, target="/src")
        result = assessor.assess(sub, tmp_path)
        assert result.engine == "sast"
        assert len(result.findings) == 1
        assert result.findings[0].source == "sast"

    def test_nonzero_exit_with_no_findings_is_noted(self, tmp_path):
        assessor = self._sast_with_fake_report(tmp_path, {"findings": []}, returncode=1)
        sub = Submission(name="web", system_type=SystemType.CODE_REPO, target="/src")
        result = assessor.assess(sub, tmp_path)
        assert result.findings == []
        assert "exited 1" in result.notes

    def test_missing_agent_dir_raises(self, tmp_path):
        assessor = SubprocessAgentAssessor(
            engine="sast",
            agent_dir=tmp_path / "does-not-exist",
            build_argv=lambda s, o: ["x"],
            locate_report=lambda s, o, r: {},
            normalize=lambda d: [],
        )
        sub = Submission(name="w", system_type=SystemType.CODE_REPO, target="/src")
        with pytest.raises(AssessorError):
            assessor.assess(sub, tmp_path)


class TestArgvBuilders:
    def test_dast_passes_auth_notes(self, tmp_path):
        assessor = dast_assessor()
        sub = Submission(name="app", system_type=SystemType.WEB_APP,
                         target="http://localhost:5173", notes="user/pass")
        argv = assessor.build_argv(sub, tmp_path)
        assert "--base-url" in argv and "http://localhost:5173" in argv
        assert "--auth-notes" in argv

    def test_k8s_passes_context(self, tmp_path):
        assessor = k8s_assessor()
        sub = Submission(name="c", system_type=SystemType.KUBERNETES, target="kind-prod")
        argv = assessor.build_argv(sub, tmp_path)
        assert argv[-2:] == ["--context", "kind-prod"]


class TestChecklist:
    def test_saas_produces_control_findings(self, tmp_path):
        sub = Submission(name="vendorX", system_type=SystemType.SAAS, target="vendorX")
        result = ChecklistAssessor().assess(sub, tmp_path)
        assert result.engine == "checklist"
        assert result.findings
        assert all(f.source == "checklist" for f in result.findings)
        assert any("SSO" in f.title for f in result.findings)

    def test_unknown_type_falls_back_to_other(self, tmp_path):
        sub = Submission(name="thing", system_type=SystemType.OTHER, target="?")
        result = ChecklistAssessor().assess(sub, tmp_path)
        assert result.findings


class TestRouter:
    @pytest.mark.parametrize(
        ("stype", "engine"),
        [
            (SystemType.CODE_REPO, "sast"),
            (SystemType.WEB_APP, "dast"),
            (SystemType.KUBERNETES, "k8s"),
        ],
    )
    def test_scannable_types_dispatch_to_agents(self, stype, engine):
        assert assessor_for(stype).engine == engine

    @pytest.mark.parametrize(
        "stype",
        [SystemType.SAAS, SystemType.BROWSER_EXTENSION, SystemType.MCP, SystemType.OTHER],
    )
    def test_unscannable_types_use_checklist(self, stype):
        assert isinstance(assessor_for(stype), ChecklistAssessor)
