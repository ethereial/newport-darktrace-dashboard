"""Settings come from environment variables. Secrets stay on the server."""

from __future__ import annotations

import os
from dataclasses import dataclass

DEMO_SESSION_SECRET = "demo-only-not-for-production"
DEFAULT_ACCESS_ID = "dt-30624-01-threat-visualiser-instance"
DEFAULT_UI_BASE = "https://dt-30624-01.ui.darktrace.com"
DEFAULT_APP_BASE = "http://127.0.0.1:8080"


def _flag(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _text(name: str, default: str = "") -> str:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip()


@dataclass(frozen=True)
class Settings:
    demo_mode: bool
    entra_tenant_id: str
    entra_client_id: str
    entra_client_secret: str
    entra_allowed_group_id: str
    app_base_url: str
    session_secret: str
    darktrace_client_id: str
    darktrace_client_secret: str
    darktrace_access_id: str
    darktrace_ui_base: str
    darktrace_deployment_id: str
    darktrace_email_access_id: str
    darktrace_dmarc_access_id: str
    darktrace_csensor_access_id: str
    cache_seconds: int = 60
    refresh_seconds: int = 60

    @classmethod
    def from_env(cls) -> Settings:
        demo = _flag("DEMO_MODE", False)
        secret = _text("SESSION_SECRET")
        if demo and not secret:
            secret = DEMO_SESSION_SECRET
        return cls(
            demo_mode=demo,
            entra_tenant_id=_text("ENTRA_TENANT_ID"),
            entra_client_id=_text("ENTRA_CLIENT_ID"),
            entra_client_secret=_text("ENTRA_CLIENT_SECRET"),
            entra_allowed_group_id=_text("ENTRA_ALLOWED_GROUP_ID"),
            app_base_url=_text("APP_BASE_URL", DEFAULT_APP_BASE).rstrip("/"),
            session_secret=secret,
            darktrace_client_id=_text("DARKTRACE_CLIENT_ID"),
            darktrace_client_secret=_text("DARKTRACE_CLIENT_SECRET"),
            darktrace_access_id=_text("DARKTRACE_ACCESS_ID", DEFAULT_ACCESS_ID),
            darktrace_ui_base=_text("DARKTRACE_UI_BASE", DEFAULT_UI_BASE).rstrip("/"),
            darktrace_deployment_id=_text("DARKTRACE_DEPLOYMENT_ID"),
            darktrace_email_access_id=_text("DARKTRACE_EMAIL_ACCESS_ID"),
            darktrace_dmarc_access_id=_text("DARKTRACE_DMARC_ACCESS_ID"),
            darktrace_csensor_access_id=_text("DARKTRACE_CSENSOR_ACCESS_ID"),
        )

    @property
    def entra_configured(self) -> bool:
        return all(
            (
                self.entra_tenant_id,
                self.entra_client_id,
                self.entra_client_secret,
                self.entra_allowed_group_id,
            )
        )

    @property
    def darktrace_configured(self) -> bool:
        return bool(self.darktrace_client_id and self.darktrace_client_secret)

    @property
    def auth_required(self) -> bool:
        # Practice mode with no Microsoft app stays open so a demo can boot.
        # Filling in the Microsoft settings turns sign-in on, even in demo mode.
        if self.demo_mode and not self.entra_configured:
            return False
        return True

    @property
    def session_is_placeholder(self) -> bool:
        return self.session_secret in {"", DEMO_SESSION_SECRET}


def configuration_problems(settings: Settings) -> list[str]:
    """Plain-language blockers for a live dashboard. Demo mode has none."""
    if settings.demo_mode:
        return []
    problems: list[str] = []
    if not settings.entra_configured:
        problems.append(
            "Microsoft sign-in is incomplete. Set ENTRA_TENANT_ID, ENTRA_CLIENT_ID, "
            "ENTRA_CLIENT_SECRET, and ENTRA_ALLOWED_GROUP_ID."
        )
    if not settings.darktrace_configured:
        problems.append(
            "Darktrace credentials are empty. Set DARKTRACE_CLIENT_ID and "
            "DARKTRACE_CLIENT_SECRET from the Darktrace client application."
        )
    if settings.session_is_placeholder:
        problems.append(
            "SESSION_SECRET is still the practice value. On the server, run "
            "openssl rand -hex 32 and put the result in SESSION_SECRET."
        )
    if not settings.app_base_url.startswith("https://"):
        problems.append(
            "APP_BASE_URL should be the public https address of this dashboard, "
            "with no path on the end. Microsoft will refuse sign-in if it does not "
            "match the redirect URI exactly."
        )
    return problems
