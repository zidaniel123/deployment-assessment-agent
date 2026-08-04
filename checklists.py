"""Type-specific security control checklists.

For systems the scanning agents cannot assess — a purchased SaaS product, a
browser extension, an MCP server — v1 emits the controls that must be verified
before the system is trusted in production. Each item is a control to confirm,
surfaced as a low/medium/informational finding with the control as its
remediation. This is deliberately conservative: nothing here claims an exploit,
it flags what a human must check.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from schemas import Severity, SystemType


@dataclass(frozen=True)
class ChecklistItem:
    title: str
    severity: Severity
    description: str
    control: str
    references: tuple[str, ...] = field(default_factory=tuple)


_SAAS: tuple[ChecklistItem, ...] = (
    ChecklistItem(
        "SSO / SAML enforced for all users",
        Severity.HIGH,
        "A new SaaS product without enforced SSO leaves accounts outside central "
        "identity, MFA, and deprovisioning.",
        "Enforce SSO/SAML with the corporate IdP; disable local passwords; require MFA.",
        ("https://owasp.org/www-project-top-ten/",),
    ),
    ChecklistItem(
        "Least-privilege API tokens and scopes",
        Severity.MEDIUM,
        "Integration tokens issued to the product should be scoped and rotatable.",
        "Issue scoped tokens, store them in the secrets manager, and set rotation.",
        (),
    ),
    ChecklistItem(
        "Data classification, residency, and retention reviewed",
        Severity.MEDIUM,
        "Determine what data the product stores, where, and for how long.",
        "Confirm data residency and retention meet policy; sign a DPA if PII is involved.",
        (),
    ),
    ChecklistItem(
        "Vendor security posture evidence (SOC 2 / ISO 27001)",
        Severity.LOW,
        "Third-party assurance for a newly purchased product.",
        "Obtain and review the current SOC 2 Type II or ISO 27001 report.",
        (),
    ),
    ChecklistItem(
        "Audit logging exported to central SIEM",
        Severity.MEDIUM,
        "Admin and auth events should be observable outside the product.",
        "Enable audit log export and forward to the SIEM; alert on admin changes.",
        (),
    ),
)

_BROWSER_EXTENSION: tuple[ChecklistItem, ...] = (
    ChecklistItem(
        "Requested permissions are minimal and justified",
        Severity.HIGH,
        "Broad host permissions (<all_urls>) or tabs/webRequest let an extension "
        "read or alter every page.",
        "Review manifest permissions; require least privilege; justify each host match.",
        ("https://developer.chrome.com/docs/extensions/develop/concepts/declare-permissions",),
    ),
    ChecklistItem(
        "No remote-code execution or remotely hosted scripts",
        Severity.HIGH,
        "Loading code from a remote origin at runtime defeats review and can change "
        "behavior after approval.",
        "Confirm the bundle is self-contained; forbid remote script/eval; pin the version.",
        (),
    ),
    ChecklistItem(
        "Content Security Policy is restrictive",
        Severity.MEDIUM,
        "A weak CSP in an extension page enables injection.",
        "Set a strict manifest CSP; disallow unsafe-inline and remote sources.",
        (),
    ),
    ChecklistItem(
        "Update channel and publisher are trusted",
        Severity.MEDIUM,
        "Auto-updates can ship new code silently.",
        "Verify the publisher, enforce install via managed policy, and pin allowed IDs.",
        (),
    ),
)

_MCP: tuple[ChecklistItem, ...] = (
    ChecklistItem(
        "Tool permissions are least-privilege",
        Severity.HIGH,
        "An MCP server exposes tools to a model; over-broad tools (shell, write, "
        "network) widen the blast radius of prompt injection.",
        "Grant only the tools required; deny shell/file-write/network unless essential.",
        ("https://modelcontextprotocol.io/",),
    ),
    ChecklistItem(
        "Untrusted content cannot escalate to tool calls",
        Severity.HIGH,
        "Content the server returns can carry injected instructions.",
        "Treat tool output as data; require human approval for high-impact tools.",
        (),
    ),
    ChecklistItem(
        "Authentication and transport are secured",
        Severity.MEDIUM,
        "A network-exposed MCP server needs auth and TLS.",
        "Require authentication, bind to loopback or an authenticated gateway, use TLS.",
        (),
    ),
    ChecklistItem(
        "Secrets are not exposed to the model context",
        Severity.MEDIUM,
        "Tokens the server holds must not leak into prompts or logs.",
        "Keep credentials host-side; redact them from tool results and transcripts.",
        (),
    ),
)

_OTHER: tuple[ChecklistItem, ...] = (
    ChecklistItem(
        "Authentication and authorization reviewed",
        Severity.MEDIUM,
        "Baseline access-control review for a newly deployed system.",
        "Confirm authentication, least-privilege authorization, and no default credentials.",
        (),
    ),
    ChecklistItem(
        "Network exposure minimized",
        Severity.MEDIUM,
        "Determine what is reachable and from where.",
        "Restrict inbound exposure; place behind an authenticated gateway where possible.",
        (),
    ),
    ChecklistItem(
        "Logging and monitoring in place",
        Severity.LOW,
        "The system should be observable.",
        "Ensure security-relevant events are logged and forwarded to the SIEM.",
        (),
    ),
)

CHECKLISTS: dict[SystemType, tuple[ChecklistItem, ...]] = {
    SystemType.SAAS: _SAAS,
    SystemType.BROWSER_EXTENSION: _BROWSER_EXTENSION,
    SystemType.MCP: _MCP,
    SystemType.OTHER: _OTHER,
}
