"""The Darktrace client is GET-only aside from the token request."""

import time
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest

from app.darktrace import TOKEN_URL, DarktraceClient, DarktraceError
from app.service import LiveSource
from tests.helpers import make_settings as _settings


def _client(handler, deployment_id="45125") -> DarktraceClient:
    return DarktraceClient(
        "client-id",
        "super-secret-value",
        deployment_id,
        http=httpx.Client(transport=httpx.MockTransport(handler)),
    )


def test_token_is_cached_and_api_calls_are_get():
    posts: list[str] = []
    gets: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            posts.append(str(request.url))
            body = parse_qs(request.content.decode())
            assert body["grant_type"] == ["client_credentials"]
            assert body["scope"] == [".default"]
            assert body["deployment_id"] == ["45125"]
            assert body["client_secret"] == ["super-secret-value"]
            return httpx.Response(200, json={"access_token": "tok-test", "expires_in": 3600})
        assert request.method == "GET"
        gets.append(str(request.url))
        assert request.headers["authorization"] == "Bearer tok-test"
        if request.url.path == "/products":
            return httpx.Response(200, json={"products": []})
        return httpx.Response(200, json={"ok": True})

    client = _client(handler)
    assert client.get_json("dt-30624-01-threat-visualiser-instance", "/modelbreaches", {"starttime": 5}) == {
        "ok": True
    }
    assert client.get_catalog() == {"products": []}
    client.get_json("dt-30624-01-threat-visualiser-instance", "/status")
    assert posts == [TOKEN_URL]
    assert any(
        item.startswith(
            "https://api.darktrace.com/products/dt-30624-01-threat-visualiser-instance/modelbreaches"
        )
        for item in gets
    )
    assert all(item.startswith("https://api.darktrace.com/") for item in gets)


def test_credential_errors_do_not_include_the_secret():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            json={"error": "invalid_client", "error_description": "bad client_secret=super-secret-value"},
        )

    client = _client(handler)
    with pytest.raises(DarktraceError) as caught:
        client.get_catalog()
    assert "super-secret-value" not in str(caught.value)
    assert "refused" in str(caught.value)


def test_a_rejected_api_call_retries_the_token_once():
    state = {"posts": 0, "gets": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            state["posts"] += 1
            return httpx.Response(
                200, json={"access_token": f"tok-{state['posts']}", "expires_in": 3600}
            )
        state["gets"] += 1
        if state["gets"] == 1:
            return httpx.Response(401, json={"error": "expired"})
        assert request.headers["authorization"] == "Bearer tok-2"
        return httpx.Response(200, json={"ok": True})

    client = _client(handler, deployment_id="")
    assert client.get_json("dt-30624-01", "/modelbreaches") == {"ok": True}
    assert state["posts"] == 2
    assert state["gets"] == 2


def test_live_fetch_uses_documented_read_paths_and_caches():
    calls: list[tuple[str, str]] = []
    now_ms = int(time.time() * 1000)

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url).split("?", 1)[0]))
        if request.method == "POST":
            assert str(request.url) == TOKEN_URL
            return httpx.Response(200, json={"access_token": "tok-test", "expires_in": 3600})
        assert request.method == "GET"
        path = request.url.path
        if path == "/products":
            return httpx.Response(
                200,
                json={
                    "products": [
                        {
                            "accessId": "dt-30624-01-threat-visualiser-instance",
                            "productId": "uuid-net",
                            "name": "dt-30624-01",
                        },
                        {"accessId": "dt-30624-01-dmarc", "productId": "uuid-dmarc", "name": "DMARC"},
                        {"accessId": "dt-30624-01-csensor", "productId": "uuid-cs", "name": "cSensor"},
                    ]
                },
            )
        if path.endswith("/modelbreaches"):
            assert request.url.params["minscore"] == "0"
            assert "starttime" in request.url.params
            return httpx.Response(
                200,
                json=[
                    {
                        "pbid": 42,
                        "score": 0.22,
                        "time": now_ms - 3_600_000,
                        "model": {"then": {"name": "Anomalous Connection"}},
                        "device": {"hostname": "wwtp-hmi-01"},
                    }
                ],
            )
        if path.endswith("/aianalyst/incidentevents"):
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "aaaaaaaa-1111-4000-8000-000000000099",
                        "title": "Possible HTTP Command and Control",
                        "aiaScore": 91,
                        "createdAt": now_ms - 3_600_000,
                        "breachDevices": [{"hostname": "cityhall-pc-14"}],
                    }
                ],
            )
        if path.endswith("/agemail/api/ep/api/v1.0/emails/search"):
            assert request.url.params["query"] == "*"
            return httpx.Response(200, json={"emails": []})
        if path.endswith("/agemail/api/ep/api/v1.0/dash/action_summary"):
            return httpx.Response(200, json={"held": 1, "actioned": 0})
        if path.endswith("/domains"):
            return httpx.Response(
                200, json={"domains": [{"domain": "newportoregon.gov", "policy": "reject", "compliance": 99}]}
            )
        if path.endswith("/status"):
            return httpx.Response(
                200,
                json={"version": "7.2.14", "hostname": "dt-30624-01", "time": now_ms - 60_000},
            )
        return httpx.Response(200, json={})

    client = _client(handler, deployment_id="")
    source = LiveSource(_settings(demo_mode=False), client, cache_seconds=60)
    first = source("score", "desc")
    get_count = sum(1 for method, _url in calls if method == "GET")
    second = source("device", "asc")
    assert any(item.title == "Possible HTTP Command and Control" for item in first.incidents)
    assert any(item.device == "wwtp-hmi-01" for item in first.breaches_7d) or any(
        item.device == "wwtp-hmi-01" for item in first.critical
    )
    assert first.email.held == 1
    assert first.dmarc.domains[0].policy == "reject"
    methods = {method for method, _url in calls}
    assert methods <= {"GET", "POST"}
    assert sum(1 for method, _url in calls if method == "POST") == 1
    paths = [url for method, url in calls if method == "GET"]
    assert "https://api.darktrace.com/products" in paths
    assert any(url.endswith("/modelbreaches") for url in paths)
    assert any(url.endswith("/aianalyst/incidentevents") for url in paths)
    assert any(url.endswith("/antigena") for url in paths)
    assert any("/summarystatistics" in url for url in paths)
    assert any(url.endswith("/domains") for url in paths)
    assert any(url.endswith("/sources") for url in paths)
    assert second.incident_total == first.incident_total
    assert sum(1 for method, _url in calls if method == "GET") == get_count


def test_source_has_no_write_methods():
    root = Path(__file__).resolve().parents[1]
    text = (root / "app" / "darktrace.py").read_text(encoding="utf-8")
    assert text.count(".post(") == 1
    assert ".put(" not in text
    assert ".delete(" not in text
    assert ".patch(" not in text
    auth = (root / "app" / "authz.py").read_text(encoding="utf-8")
    assert "https://graph.microsoft.com/v1.0/me/checkMemberGroups" in auth
