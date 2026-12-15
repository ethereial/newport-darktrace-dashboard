"""Load dashboard data, with a short server-side cache."""

from __future__ import annotations

import threading
import time
from typing import Any, Callable

from app.config import Settings
from app.darktrace import DarktraceClient, DarktraceError
from app.demo import demo_raw
from app.logic import (
    WEEK_MS,
    Dashboard,
    build_dashboard,
    choose_products,
    list_products,
)

Clock = Callable[[], float]


class Cached:
    def __init__(self, loader: Callable[[], Any], seconds: int, clock: Clock | None = None) -> None:
        self.loader = loader
        self.seconds = seconds
        self.clock = clock or time.monotonic
        self._value: Any = None
        self._at: float | None = None
        self._lock = threading.Lock()

    def get(self) -> Any:
        with self._lock:
            now = self.clock()
            if self._value is not None and self._at is not None and now - self._at < self.seconds:
                return self._value
            value = self.loader()
            self._value = value
            self._at = now
            return value


def _now_ms() -> int:
    return int(time.time() * 1000)


def _grab(client: DarktraceClient, product_id: str, path: str, params: dict | None = None):
    try:
        return client.get_json(product_id, path, params), None
    except DarktraceError as exc:
        return None, str(exc)


def _empty_raw(fatal: str | None = None) -> dict:
    return {
        "incidents": None,
        "incidents_error": None,
        "breaches": None,
        "breaches_error": None,
        "antigena": None,
        "antigena_error": None,
        "email": {
            "action_summary": None,
            "dash_stats": None,
            "search": None,
            "user_anomaly": None,
            "error": None,
        },
        "dmarc": {"product_found": False, "domains": None, "sources": None, "error": None},
        "health": {"status": None, "csensor_stats": None, "sensor_status": None, "error": None},
        "notices": [],
        "fatal": fatal,
    }


def fetch_email(client: DarktraceClient, product_id: str, start_ms: int, now_ms: int) -> dict:
    action, err_action = _grab(
        client, product_id, "/agemail/api/ep/api/v1.0/dash/action_summary", {"days": 7}
    )
    stats, err_stats = _grab(
        client, product_id, "/agemail/api/ep/api/v1.0/dash/dash_stats", {"days": 7}
    )
    anomaly, err_anomaly = _grab(
        client,
        product_id,
        "/agemail/api/ep/api/v1.0/dash/user_anomaly",
        {"days": 7, "limit": 10},
    )
    search, err_search = _grab(
        client,
        product_id,
        "/agemail/api/ep/api/v1.0/emails/search",
        {
            "query": "*",
            "page": 0,
            "itemsPerPage": 20,
            "timeFrom": start_ms // 1000,
            "timeTo": now_ms // 1000,
        },
    )
    found = any(item is not None for item in (action, stats, anomaly, search))
    errors = [item for item in (err_action, err_stats, err_anomaly, err_search) if item]
    return {
        "action_summary": action,
        "dash_stats": stats,
        "search": search,
        "user_anomaly": anomaly,
        "error": None if found else ("; ".join(errors) or "Email security data is not available"),
    }


def fetch_dmarc(client: DarktraceClient, product_id: str | None) -> dict:
    if not product_id:
        return {"product_found": False, "domains": None, "sources": None, "error": None}
    domains, err_domains = _grab(client, product_id, "/domains")
    sources, err_sources = _grab(client, product_id, "/sources")
    if domains is None and sources is None:
        return {
            "product_found": True,
            "domains": None,
            "sources": None,
            "error": err_domains or err_sources,
        }
    return {"product_found": True, "domains": domains, "sources": sources, "error": None}


def fetch_raw(client: DarktraceClient, settings: Settings, now_ms: int) -> dict:
    notices: list[str] = []
    try:
        catalog = client.get_catalog()
    except DarktraceError as exc:
        message = str(exc)
        if any(phrase in message for phrase in ("refused", "sign-in", "access token")):
            raw = _empty_raw(message)
            return raw
        notices.append(f"Product list: {message}")
        products = []
    else:
        products = list_products(catalog)

    chosen = choose_products(products, settings)
    network_id = chosen.network_id
    start = now_ms - WEEK_MS
    breaches, breaches_error = _grab(
        client,
        network_id,
        "/modelbreaches",
        {
            "starttime": start,
            "minscore": 0,
            "includeacknowledged": "true",
            "deviceattop": "true",
            "includebreachurl": "true",
            "historicmodelonly": "true",
        },
    )
    incidents, incidents_error = _grab(
        client,
        network_id,
        "/aianalyst/incidentevents",
        {"starttime": start, "includeacknowledged": "true"},
    )
    antigena, antigena_error = _grab(client, network_id, "/antigena")
    status, status_error = _grab(
        client,
        network_id,
        "/status",
        {"includechildren": "true", "fast": "true"},
    )
    csensor_stats, csensor_error = _grab(
        client, network_id, "/summarystatistics", {"csensor": "true"}
    )
    email = fetch_email(client, network_id, start, now_ms)
    if (
        email["error"]
        and chosen.email_id
        and chosen.email_id != network_id
    ):
        email = fetch_email(client, chosen.email_id, start, now_ms)
    sensor_status = None
    sensor_error = None
    if chosen.csensor_id and chosen.csensor_id != network_id:
        sensor_status, sensor_error = _grab(
            client, chosen.csensor_id, "/status", {"fast": "true"}
        )
    health_error = None
    if status is None and csensor_stats is None and sensor_status is None:
        health_error = status_error or csensor_error or sensor_error
    return {
        "incidents": incidents,
        "incidents_error": incidents_error,
        "breaches": breaches,
        "breaches_error": breaches_error,
        "antigena": antigena,
        "antigena_error": antigena_error,
        "email": email,
        "dmarc": fetch_dmarc(client, chosen.dmarc_id),
        "health": {
            "status": status,
            "csensor_stats": csensor_stats,
            "sensor_status": sensor_status,
            "error": health_error,
        },
        "notices": notices,
        "fatal": None,
    }


class DemoSource:
    def __init__(self, ui_base: str, cache_seconds: int = 60) -> None:
        self.ui_base = ui_base
        self._cache = Cached(lambda: demo_raw(_now_ms()), cache_seconds)

    def __call__(self, sort: str, direction: str) -> Dashboard:
        now = _now_ms()
        return build_dashboard(self._cache.get(), now, self.ui_base, sort, direction, demo=True)


class LiveSource:
    def __init__(self, settings: Settings, client: DarktraceClient, cache_seconds: int = 60) -> None:
        self.settings = settings
        self.client = client
        self._cache = Cached(lambda: fetch_raw(client, settings, _now_ms()), cache_seconds)

    def __call__(self, sort: str, direction: str) -> Dashboard:
        now = _now_ms()
        return build_dashboard(
            self._cache.get(),
            now,
            self.settings.darktrace_ui_base,
            sort,
            direction,
            demo=False,
        )


def build_provider(settings: Settings):
    if settings.demo_mode:
        return DemoSource(settings.darktrace_ui_base, settings.cache_seconds)
    client = DarktraceClient(
        settings.darktrace_client_id,
        settings.darktrace_client_secret,
        settings.darktrace_deployment_id,
    )
    return LiveSource(settings, client, settings.cache_seconds)
