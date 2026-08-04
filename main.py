"""Deployment assessment agent — CLI.

Manual submission of a newly deployed system in, a security assessment and a
Jira ticket out. Flow:

    intake (flags or --submission-file)
      -> route by system_type to an assessor
      -> assessor runs the right engine (sast/dast/k8s) or a control checklist
      -> normalize findings
      -> file ONE summary Jira ticket (dry-run unless Jira is configured)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dotenv import load_dotenv
from loguru import logger
from pydantic import ValidationError

from jira_client import _dump_result_json, client_from_env
from router import assessor_for
from schemas import Submission, SystemType

load_dotenv()


def _configure_logging() -> None:
    logger.remove()
    logger.add(sys.stderr, backtrace=False, diagnose=False)


def _submission_from_args(args: argparse.Namespace) -> Submission:
    if args.submission_file:
        raw = json.loads(Path(args.submission_file).read_text(encoding="utf-8"))
        return Submission.model_validate(raw)
    if not (args.name and args.type and args.target):
        raise SystemExit(
            "Provide --submission-file, or all of --name, --type, and --target."
        )
    return Submission(
        name=args.name,
        system_type=SystemType(args.type),
        target=args.target,
        owner=args.owner or "",
        environment=args.environment or "production",
        notes=args.notes or "",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Assess a newly deployed system and open a Jira ticket for what needs fixing."
    )
    parser.add_argument("--submission-file", help="Path to a JSON submission (overrides flags).")
    parser.add_argument("--name", help="System name, e.g. billing-api.")
    parser.add_argument(
        "--type",
        choices=[t.value for t in SystemType],
        help="System type (selects the assessor).",
    )
    parser.add_argument(
        "--target",
        help="URL (web_app), local path (code_repo), kube-context (kubernetes), or vendor name (saas).",
    )
    parser.add_argument("--owner", help="Team/person accountable for remediation.")
    parser.add_argument("--environment", help="Deployment environment (default: production).")
    parser.add_argument("--notes", help="Free-text context; for web_app, used as auth notes.")
    parser.add_argument("--output-dir", default="outputs", help="Where reports and the ticket land.")
    return parser


def run(args: argparse.Namespace) -> int:
    try:
        submission = _submission_from_args(args)
    except (ValidationError, ValueError, json.JSONDecodeError) as exc:
        raise SystemExit(f"Invalid submission: {exc}") from None

    output_dir = Path(args.output_dir) / _slug(submission.name)
    output_dir.mkdir(parents=True, exist_ok=True)

    logger.info(f"Assessing {submission.name} ({submission.system_type.value}) -> {submission.target}")
    assessor = assessor_for(submission.system_type)
    result = assessor.assess(submission, output_dir)
    logger.success(
        f"Assessment complete: {len(result.findings)} findings via {result.engine} "
        f"({result.severity_counts() or 'none'})"
    )

    result_path = _dump_result_json(result, output_dir)
    logger.info(f"Assessment written to {result_path}")

    client = client_from_env(output_dir)
    ticket = client.create_issue(result)
    if ticket.dry_run:
        logger.success(f"Dry-run ticket rendered: {ticket.body_path}")
    else:
        logger.success(f"Jira ticket created: {ticket.key} — {ticket.url}")

    _print_summary(submission, result, ticket)
    return 0


def _slug(name: str) -> str:
    return "".join(c if c.isalnum() else "-" for c in name).strip("-").lower() or "assessment"


def _print_summary(submission, result, ticket) -> None:
    print()
    print("=" * 60)
    print(f"  Assessment: {submission.name} ({submission.system_type.value})")
    print(f"  Engine: {result.engine}")
    print(f"  Findings: {len(result.findings)}")
    for sev, count in result.severity_counts().items():
        print(f"    - {sev}: {count}")
    if ticket.dry_run:
        print(f"  Jira: DRY-RUN (rendered to {ticket.body_path})")
    else:
        print(f"  Jira: {ticket.key} — {ticket.url}")
    print("=" * 60)
    print("  Automated assessment. Validate findings before acting on the ticket.")


def main() -> None:
    _configure_logging()
    args = _build_parser().parse_args()
    raise SystemExit(run(args))


if __name__ == "__main__":
    main()
