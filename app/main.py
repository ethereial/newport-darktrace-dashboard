"""City of Newport Darktrace dashboard."""

from __future__ import annotations

import logging
import secrets
import warnings
from pathlib import Path

import authlib.deprecate

# Authlib turns this warning on, then keeps importing httpx. Silence it before that import.
warnings.filterwarnings("ignore", message="The httpx module is deprecated")

from authlib.integrations.starlette_client import OAuth
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from app.authz import decide_membership, display_name, graph_is_member, groups_from_token
from app.config import Settings, configuration_problems
from app.redact import install_redaction
from app.service import build_provider

BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
logger = logging.getLogger("app")

_SECURITY_HEADERS = (
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"same-origin"),
    (b"x-frame-options", b"SAMEORIGIN"),
    (
        b"content-security-policy",
        b"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; "
        b"img-src 'self'; base-uri 'self'; frame-ancestors 'self'",
    ),
)


class SecurityHeadersMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or [])
                headers.extend(_SECURITY_HEADERS)
                if scope.get("path") in {"/", "/login", "/access-denied", "/setup"}:
                    headers.append((b"cache-control", b"no-store"))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_headers)


def _render(request: Request, name: str, context: dict, status_code: int = 200):
    payload = {"request": request, **context}
    return templates.TemplateResponse(request, name, payload, status_code=status_code)


def _current_user(request: Request) -> dict | None:
    user = request.session.get("user")
    if isinstance(user, dict) and user.get("name"):
        return user
    return None


def _oauth(settings: Settings) -> OAuth:
    oauth = OAuth()
    if settings.entra_configured:
        oauth.register(
            name="entra",
            client_id=settings.entra_client_id,
            client_secret=settings.entra_client_secret,
            server_metadata_url=(
                "https://login.microsoftonline.com/"
                f"{settings.entra_tenant_id}/v2.0/.well-known/openid-configuration"
            ),
            client_kwargs={
                "scope": "openid profile email User.Read GroupMember.Read.All",
                "code_challenge_method": "S256",
            },
        )
    return oauth


def create_app(settings: Settings | None = None, provider=None) -> FastAPI:
    settings = settings or Settings.from_env()
    if not logging.getLogger().handlers:
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    install_redaction()
    app = FastAPI(title="Newport Darktrace", docs_url=None, redoc_url=None, openapi_url=None)
    secret = settings.session_secret or secrets.token_hex(32)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        SessionMiddleware,
        secret_key=secret,
        session_cookie="newport_dt",
        max_age=8 * 60 * 60,
        same_site="lax",
        https_only=settings.app_base_url.lower().startswith("https://"),
        path="/",
    )
    app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
    if provider is None:
        provider = build_provider(settings)
    oauth = _oauth(settings)
    app.state.settings = settings
    app.state.provider = provider

    @app.get("/health")
    def health() -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "demo": settings.demo_mode,
                "auth": "entra" if settings.auth_required else "off",
            }
        )

    @app.get("/login", response_class=HTMLResponse)
    def login(request: Request):
        return _render(
            request,
            "login.html",
            {"auth_required": settings.auth_required, "demo": settings.demo_mode},
        )

    @app.get("/setup", response_class=HTMLResponse)
    def setup(request: Request):
        problems = configuration_problems(settings)
        if not problems and settings.demo_mode:
            return RedirectResponse("/", status_code=303)
        return _render(
            request,
            "setup.html",
            {"problems": problems or ["The dashboard is ready. Open the home page."]},
            status_code=200 if not problems else 503,
        )

    @app.get("/access-denied", response_class=HTMLResponse)
    def access_denied(request: Request):
        email = request.session.get("denied_email") or ""
        return _render(request, "denied.html", {"email": email}, status_code=403)

    @app.get("/auth/login")
    async def auth_login(request: Request):
        if not settings.entra_configured:
            return RedirectResponse("/setup", status_code=303)
        redirect_uri = settings.app_base_url.rstrip("/") + "/auth/callback"
        return await oauth.entra.authorize_redirect(request, redirect_uri)

    @app.get("/auth/callback")
    async def auth_callback(request: Request):
        if not settings.entra_configured:
            return RedirectResponse("/setup", status_code=303)
        try:
            token = await oauth.entra.authorize_access_token(request)
        except Exception as exc:
            logger.info("Microsoft sign-in did not complete (%s)", type(exc).__name__)
            return _render(
                request,
                "setup.html",
                {
                    "problems": [
                        "Microsoft sign-in did not finish. Check that the redirect URI "
                        "in the Entra app is exactly APP_BASE_URL plus /auth/callback, "
                        "including https."
                    ]
                },
                status_code=400,
            )
        groups = groups_from_token(token)
        allowed = settings.entra_allowed_group_id
        graph = None
        if not (
            groups is not None
            and allowed.strip().lower() in {item.strip().lower() for item in groups}
        ):
            graph = graph_is_member(str(token.get("access_token") or ""), allowed)
        decision = decide_membership(groups, graph, allowed)
        name, email = display_name(token)
        if decision == "allow":
            request.session["user"] = {"name": name, "email": email}
            request.session.pop("denied_email", None)
            return RedirectResponse("/", status_code=303)
        request.session.pop("user", None)
        if decision == "config_error":
            return _render(
                request,
                "setup.html",
                {
                    "problems": [
                        "Microsoft accepted the sign-in, but this app could not check "
                        "the IT security group. Grant admin consent for the Microsoft "
                        "Graph permission GroupMember.Read.All, or turn on security-group "
                        "claims in the token. Then try again."
                    ]
                },
                status_code=403,
            )
        request.session["denied_email"] = email
        return RedirectResponse("/access-denied", status_code=303)

    @app.post("/auth/logout")
    def logout(request: Request):
        request.session.clear()
        return RedirectResponse("/login", status_code=303)

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request, sort: str = "score", dir: str = "desc"):
        problems = configuration_problems(settings)
        if problems:
            return _render(request, "setup.html", {"problems": problems}, status_code=503)
        if settings.auth_required and _current_user(request) is None:
            return RedirectResponse("/login", status_code=303)
        if sort not in {"score", "time", "device"}:
            sort = "score"
        direction = dir if dir in {"asc", "desc"} else "desc"
        dashboard = provider(sort, direction)
        return _render(
            request,
            "dashboard.html",
            {
                "dash": dashboard,
                "user": _current_user(request),
                "sort": sort,
                "direction": direction,
                "refresh_seconds": settings.refresh_seconds,
                "auth_required": settings.auth_required,
            },
        )

    return app


app = create_app()
