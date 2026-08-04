"""Assessors: run the right engine for a submission and return findings.

The orchestration model chosen for v1: reuse the existing agents. A code repo
goes to sast, a web app to dast, a Kubernetes workload to kubernetes-audit. Each
is a separate application with its own virtualenv, so the boundary between this
agent and them is a subprocess, not an import — the runner is injectable so the
wiring is testable without spawning anything.

Systems the three agents cannot meaningfully scan (a purchased SaaS product, a
browser extension, an MCP server) fall back to a deterministic, type-specific
security checklist. That is honest: the items are controls to verify, emitted at
low/informational severity, not invented vulnerabilities.
"""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from loguru import logger

from checklists import CHECKLISTS
from normalize import from_dast_report, from_k8s_report, from_sast_report, load_json
from schemas import AssessmentResult, Finding, Submission, SystemType


class AssessorError(RuntimeError):
    """Raised when an engine cannot be run or its report cannot be located."""


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


# A runner takes (argv, cwd) and returns a CommandResult. Injected for testing.
CommandRunner = Callable[[list[str], str], CommandResult]


def default_runner(argv: list[str], cwd: str) -> CommandResult:
    proc = subprocess.run(  # noqa: S603 — argv is built here, never shell-interpolated
        argv, cwd=cwd, capture_output=True, text=True, check=False
    )
    return CommandResult(proc.returncode, proc.stdout, proc.stderr)


class Assessor(Protocol):
    def assess(self, submission: Submission, output_dir: Path) -> AssessmentResult: ...


def _sibling_dir(env_var: str, default_name: str) -> Path:
    """Locate a sibling agent's directory, overridable by env var.

    Defaults to a directory next to this repo (the layout the repos are checked
    out in), so the common case needs no configuration.
    """
    override = os.getenv(env_var)
    if override:
        return Path(override).expanduser()
    return Path(__file__).resolve().parent.parent / default_name


def _extract_report(stdout: str) -> dict[str, Any]:
    """Pull the report object out of mixed stdout (event lines + final report).

    The kubernetes-audit CLI streams single-line event JSON and prints the final
    report as the last JSON object. Scan every top-level object and return the
    last one that looks like a report (has a ``findings`` key).
    """
    decoder = json.JSONDecoder()
    report: dict[str, Any] = {}
    index = 0
    while index < len(stdout):
        brace = stdout.find("{", index)
        if brace == -1:
            break
        try:
            obj, end = decoder.raw_decode(stdout, brace)
        except json.JSONDecodeError:
            index = brace + 1
            continue
        index = end
        if isinstance(obj, dict) and "findings" in obj:
            report = obj
    return report


@dataclass
class SubprocessAgentAssessor:
    """Runs a sibling agent as a subprocess and normalizes its report."""

    engine: str
    agent_dir: Path
    build_argv: Callable[[Submission, Path], list[str]]
    # Given (submission, output_dir, result) -> the parsed report dict.
    locate_report: Callable[[Submission, Path, CommandResult], dict[str, Any]]
    normalize: Callable[[dict[str, Any]], list[Finding]]
    runner: CommandRunner = default_runner

    def assess(self, submission: Submission, output_dir: Path) -> AssessmentResult:
        if not self.agent_dir.exists():
            raise AssessorError(
                f"{self.engine} agent directory not found: {self.agent_dir}. "
                f"Set its *_AGENT_DIR env var or check it out beside this repo."
            )
        argv = self.build_argv(submission, output_dir)
        logger.info(f"[{self.engine}] running: {' '.join(argv)} (cwd={self.agent_dir})")
        result = self.runner(argv, str(self.agent_dir))
        if result.returncode != 0:
            logger.warning(f"[{self.engine}] exited {result.returncode}: {result.stderr[:400]}")
        report = self.locate_report(submission, output_dir, result)
        findings = self.normalize(report)
        notes = "" if findings or result.returncode == 0 else (
            f"{self.engine} exited {result.returncode} and produced no findings; "
            f"see stderr."
        )
        return AssessmentResult(
            submission=submission,
            engine=self.engine,
            findings=findings,
            report_path=str(output_dir),
            notes=notes,
        )


def _run_id(submission: Submission) -> str:
    slug = "".join(c if c.isalnum() else "-" for c in submission.name).strip("-").lower()
    return slug or "assessment"


def sast_assessor(runner: CommandRunner = default_runner) -> SubprocessAgentAssessor:
    def build_argv(submission: Submission, output_dir: Path) -> list[str]:
        return [
            "uv", "run", "--no-sync", "python", "main.py",
            "--path", submission.target,
            "--output-dir", str(output_dir),
            "--run-id", _run_id(submission),
        ]

    def locate(submission: Submission, output_dir: Path, _result: CommandResult) -> dict[str, Any]:
        return load_json(output_dir / f"{_run_id(submission)}.json")

    return SubprocessAgentAssessor(
        engine="sast",
        agent_dir=_sibling_dir("SAST_AGENT_DIR", "sast-agent"),
        build_argv=build_argv,
        locate_report=locate,
        normalize=from_sast_report,
        runner=runner,
    )


def dast_assessor(runner: CommandRunner = default_runner) -> SubprocessAgentAssessor:
    def build_argv(submission: Submission, output_dir: Path) -> list[str]:
        argv = [
            "uv", "run", "--no-sync", "python", "main.py",
            "--base-url", submission.target,
            "--output-dir", str(output_dir),
        ]
        if submission.notes.strip():
            argv += ["--auth-notes", submission.notes]
        return argv

    def locate(_submission: Submission, output_dir: Path, _result: CommandResult) -> dict[str, Any]:
        return load_json(output_dir / "pentest_results.json")

    return SubprocessAgentAssessor(
        engine="dast",
        agent_dir=_sibling_dir("DAST_AGENT_DIR", "dast-agent"),
        build_argv=build_argv,
        locate_report=locate,
        normalize=from_dast_report,
        runner=runner,
    )


def k8s_assessor(runner: CommandRunner = default_runner) -> SubprocessAgentAssessor:
    def build_argv(submission: Submission, _output_dir: Path) -> list[str]:
        argv = ["uv", "run", "--no-sync", "python", "-m", "app.cli"]
        if submission.target.strip():
            argv += ["--context", submission.target]
        return argv

    def locate(_submission: Submission, _output_dir: Path, result: CommandResult) -> dict[str, Any]:
        return _extract_report(result.stdout)

    return SubprocessAgentAssessor(
        engine="k8s",
        agent_dir=_sibling_dir("K8S_AGENT_DIR", "kubernetes-audit-agent"),
        build_argv=build_argv,
        locate_report=locate,
        normalize=from_k8s_report,
        runner=runner,
    )


@dataclass
class ChecklistAssessor:
    """Deterministic, type-specific control checklist for un-scannable systems."""

    def assess(self, submission: Submission, output_dir: Path) -> AssessmentResult:
        items = CHECKLISTS.get(submission.system_type, CHECKLISTS[SystemType.OTHER])
        findings = [
            Finding(
                title=item.title,
                severity=item.severity,
                source="checklist",
                description=item.description,
                location=submission.target or submission.name,
                remediation=item.control,
                references=list(item.references),
            )
            for item in items
        ]
        return AssessmentResult(
            submission=submission,
            engine="checklist",
            findings=findings,
            report_path=str(output_dir),
            notes=(
                "No code/endpoint/cluster to scan for this system type; emitted a "
                "control checklist to verify. Each item is a control to confirm, "
                "not a confirmed vulnerability."
            ),
        )
