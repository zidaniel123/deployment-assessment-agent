"""Map a system type to the assessor that handles it."""

from __future__ import annotations

from assessors import (
    Assessor,
    ChecklistAssessor,
    CommandRunner,
    dast_assessor,
    default_runner,
    k8s_assessor,
    sast_assessor,
)
from schemas import SystemType


def assessor_for(system_type: SystemType, runner: CommandRunner = default_runner) -> Assessor:
    """Return the assessor for a system type.

    Scannable types dispatch to a sibling agent; everything else falls back to
    the deterministic control checklist.
    """
    if system_type is SystemType.KUBERNETES:
        return k8s_assessor(runner)
    if system_type is SystemType.WEB_APP:
        return dast_assessor(runner)
    if system_type is SystemType.CODE_REPO:
        return sast_assessor(runner)
    return ChecklistAssessor()
