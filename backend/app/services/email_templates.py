"""Email templates used by authentication, scans and reports.

Each template returns (subject, text, html). Values are escaped; they never
contain secrets such as reset tokens in the HTML body beyond the link the user
already receives by mail.
"""
from __future__ import annotations

from dataclasses import dataclass
from html import escape


@dataclass(frozen=True)
class RenderedEmail:
    subject: str
    text: str
    html: str


def _layout(title: str, intro: str, body: str, link: str | None, footer: str) -> str:
    action = (
        f'<p style="margin:24px 0"><a href="{escape(link)}" '
        f'style="background:#2563eb;color:#fff;padding:10px 18px;border-radius:6px;text-decoration:none">Open VulnX</a></p>'
        if link
        else ""
    )
    return (
        '<div style="font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b1220;padding:32px">'
        '<div style="max-width:560px;margin:0 auto;background:#111a2b;border:1px solid #1f2b42;border-radius:10px;padding:28px;color:#e6edf7">'
        f'<h1 style="font-size:20px;margin:0 0 12px">{escape(title)}</h1>'
        f'<p style="color:#a9b6cc;line-height:1.6">{escape(intro)}</p>'
        f'<div style="color:#e6edf7;line-height:1.6">{body}</div>'
        f"{action}"
        f'<p style="color:#6f7f99;font-size:12px;margin-top:28px">{escape(footer)}</p>'
        "</div></div>"
    )


def verify_account(name: str, link: str) -> RenderedEmail:
    text = f"Hello {name},\n\nConfirm your VulnX email address:\n{link}\n\nIf you did not sign up, ignore this message."
    html = _layout("Confirm your email", f"Hello {name}, confirm your VulnX account.", f'<p>Verification link: <a href="{escape(link)}">{escape(link)}</a></p>', link, "VulnX security platform")
    return RenderedEmail("Confirm your VulnX email address", text, html)


def password_reset(name: str, link: str) -> RenderedEmail:
    text = f"Hello {name},\n\nReset your VulnX password:\n{link}\n\nThis link expires soon. If you did not request it, ignore this message."
    html = _layout("Reset your password", f"Hello {name}, a password reset was requested.", f'<p>Reset link: <a href="{escape(link)}">{escape(link)}</a></p>', link, "VulnX security platform")
    return RenderedEmail("Reset your VulnX password", text, html)


def scan_completed(name: str, assessment: str, asset: str, findings: int, link: str) -> RenderedEmail:
    intro = f"Assessment '{assessment}' on {asset} finished with {findings} finding(s)."
    html = _layout("Assessment complete", intro, "<p>Open the assessment to review evidence and triage.</p>", link, "A completed assessment is not proof that an application is secure.")
    return RenderedEmail(f"[VulnX] Assessment complete: {assessment}", f"Hello {name},\n\n{intro}\n{link}", html)


def critical_finding(name: str, title: str, asset: str, severity: str, link: str) -> RenderedEmail:
    intro = f"A {severity} finding needs attention on {asset}: {title}."
    html = _layout("Critical finding", intro, "<p>Review the evidence before you act on it.</p>", link, "Findings come from scanner evidence, not from AI output.")
    return RenderedEmail(f"[VulnX] {severity.upper()} finding: {title}", f"Hello {name},\n\n{intro}\n{link}", html)


def report_ready(name: str, report: str, link: str) -> RenderedEmail:
    intro = f"Your report '{report}' is ready."
    html = _layout("Report ready", intro, "<p>Download it from the reports page.</p>", link, "VulnX security platform")
    return RenderedEmail(f"[VulnX] Report ready: {report}", f"Hello {name},\n\n{intro}\n{link}", html)


def notification(name: str, title: str, body: str, link: str | None) -> RenderedEmail:
    html = _layout(title, f"Hello {name}.", f"<p>{escape(body)}</p>", link, "VulnX security platform")
    return RenderedEmail(f"[VulnX] {title}", f"Hello {name},\n\n{body}\n{link or ''}", html)


TEMPLATES = {
    "notification": notification,
    "verify_account": verify_account,
    "password_reset": password_reset,
    "scan_completed": scan_completed,
    "critical_finding": critical_finding,
    "report_ready": report_ready,
}
