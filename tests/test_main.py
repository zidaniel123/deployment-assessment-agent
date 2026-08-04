"""End-to-end run through the checklist path (no subprocess, no live Jira)."""

from __future__ import annotations

import json

from main import _build_parser, run


def _args(argv):
    return _build_parser().parse_args(argv)


def test_saas_submission_runs_end_to_end(tmp_path, monkeypatch):
    for var in ("JIRA_BASE_URL", "JIRA_EMAIL", "JIRA_API_TOKEN", "JIRA_PROJECT_KEY", "JIRA_LIVE"):
        monkeypatch.delenv(var, raising=False)
    code = run(_args([
        "--name", "VendorX",
        "--type", "saas",
        "--target", "vendorx.com",
        "--owner", "it-sec",
        "--output-dir", str(tmp_path),
    ]))
    assert code == 0
    run_dir = tmp_path / "vendorx"
    assessment = json.loads((run_dir / "assessment.json").read_text())
    assert assessment["engine"] == "checklist"
    assert assessment["findings"]
    ticket = (run_dir / "jira-ticket-vendorx.txt").read_text()
    assert "SUMMARY:" in ticket
    assert "VendorX" in ticket


def test_submission_file_is_accepted(tmp_path, monkeypatch):
    for var in ("JIRA_BASE_URL", "JIRA_EMAIL", "JIRA_API_TOKEN", "JIRA_PROJECT_KEY", "JIRA_LIVE"):
        monkeypatch.delenv(var, raising=False)
    sub = tmp_path / "sub.json"
    sub.write_text(json.dumps({
        "name": "my-mcp", "system_type": "mcp", "target": "stdio://server",
    }), encoding="utf-8")
    code = run(_args(["--submission-file", str(sub), "--output-dir", str(tmp_path)]))
    assert code == 0
    assert (tmp_path / "my-mcp" / "jira-ticket-my-mcp.txt").exists()


def test_missing_required_fields_is_a_clean_error(tmp_path):
    try:
        run(_args(["--name", "x", "--output-dir", str(tmp_path)]))
    except SystemExit as exc:
        assert "submission" in str(exc.code).lower() or exc.code != 0
    else:
        raise AssertionError("expected SystemExit for an incomplete submission")
