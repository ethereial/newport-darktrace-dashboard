"""Read-only Darktrace ActiveAI client.

The only POST this module makes is the OAuth client-credentials call to
https://auth.login.darktrace.com/oauth/token. Every product call is a GET.
Tokens and the client secret are never logged and never returned to the browser.
"""

from __future__ import annotations

import threading
import time
from typing import Any
from urllib.parse import quote

import httpx

from app.logic import validate_product_id

TOKEN_URL = "https://auth.login.darktrace.com/oauth/token"
API_ROOT = "https://api.darktrace.com"
CATALOG_URL = f"{API_ROOT}/products"


class DarktraceError(Exception):
    """A safe message. It must not contain credentials or tokens."""


class DarktraceClient:
    def __init__(
        self,
        client_id: str,
        client_secret: str,
        deployment_id: str = "",
        http: httpx.Client | None = None,
    ) -> None:
        self._client_id = client_id
        self._client_secret = client_secret
        self._deployment_id = deployment_id.strip()
        self._http = http or httpx.Client(timeout=httpx.Timeout(20.0, connect=5.0))
        self._owns_http = http is None
        self._token: str | None = None
        self._token_exp = 0.0
        self._lock = threading.Lock()

    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def get_catalog(self) -> Any:
        return self._get(CATALOG_URL)

    def get_json(self, product_id: str, path: str, params: dict | None = None) -> Any:
        try:
            product_id = validate_product_id(product_id)
        except ValueError as exc:
            raise DarktraceError(str(exc)) from None
        if not path.startswith("/"):
            path = "/" + path
        if not path.startswith("/") or ".." in path:
            raise DarktraceError("That Darktrace path is not valid")
        url = f"{API_ROOT}/products/{quote(product_id, safe='')}{path}"
        return self._get(url, params=params)

    def _get(self, url: str, params: dict | None = None, retry: bool = True) -> Any:
        token = self._bearer()
        try:
            response = self._http.get(
                url,
                params=params,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/json",
                },
            )
        except httpx.HTTPError:
            raise DarktraceError(self._path_message(url, "Could not reach Darktrace")) from None
        if response.status_code == 401 and retry:
            self._invalidate()
            return self._get(url, params=params, retry=False)
        if response.status_code >= 400:
            raise DarktraceError(
                self._path_message(url, f"Darktrace returned HTTP {response.status_code}")
            )
        if len(response.content) > 20_000_000:
            raise DarktraceError(self._path_message(url, "Darktrace returned too much data"))
        try:
            return response.json()
        except ValueError:
            raise DarktraceError(
                self._path_message(url, "Darktrace returned data that was not JSON")
            ) from None

    def _bearer(self) -> str:
        with self._lock:
            if self._token and time.time() < self._token_exp:
                return self._token
            form = {
                "client_id": self._client_id,
                "client_secret": self._client_secret,
                "scope": ".default",
                "grant_type": "client_credentials",
            }
            if self._deployment_id:
                form["deployment_id"] = self._deployment_id
            try:
                response = self._http.post(
                    TOKEN_URL,
                    data=form,
                    headers={"Accept": "application/json"},
                )
            except httpx.HTTPError:
                raise DarktraceError("Could not reach the Darktrace sign-in service") from None
            if response.status_code != 200:
                raise DarktraceError("Darktrace refused the client application credentials")
            try:
                body = response.json()
            except ValueError:
                raise DarktraceError("Darktrace did not return an access token") from None
            token = body.get("access_token") if isinstance(body, dict) else None
            if not isinstance(token, str) or not token:
                raise DarktraceError("Darktrace did not return an access token")
            expires = body.get("expires_in") if isinstance(body, dict) else None
            try:
                expires_in = int(expires) if expires is not None else 300
            except (TypeError, ValueError):
                expires_in = 300
            skewed = expires_in - 60
            if skewed < 15:
                skewed = max(5, expires_in // 2 or 5)
            self._token = token
            self._token_exp = time.time() + skewed
            return token

    def _invalidate(self) -> None:
        with self._lock:
            self._token = None
            self._token_exp = 0.0

    @staticmethod
    def _path_message(url: str, prefix: str) -> str:
        path = url.split("/products/", 1)[-1]
        path = path.split("?", 1)[0]
        if path == url:
            return prefix
        return f"{prefix} for /{path.split('/', 1)[-1]}" if "/" in path else prefix
