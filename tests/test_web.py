"""Pages a technician actually opens."""

import time

from fastapi.testclient import TestClient

from app.demo import demo_raw
from app.logic import build_dashboard
from app.main import create_app
from tests.helpers import UI, make_settings as _settings


def test_demo_dashboard_and_health():
    client = TestClient(create_app(_settings()))
    page = client.get("/")
    assert page.status_code == 200
    text = page.text
    assert "Demo mode" in text
    assert "wwtp-plc-01" in text
    assert "finance.clerk@newportoregon.gov" in text
    assert "Credential phishing" in text
    assert "newportoregon.gov" in text
    assert "cityhall-vsensor" in text
    assert "invoices-mail.example.net" in text
    assert "Read only" in text
    assert 'id="critical-count">9<' in text
    assert 'id="band-24h-high">1<' in text
    assert 'id="band-24h-medium">1<' in text
    assert 'id="band-24h-low">5<' in text
    assert 'id="band-7d-high">2<' in text
    assert 'id="band-7d-medium">1<' in text
    assert 'id="band-7d-low">6<' in text
    assert 'id="email-held">7<' in text
    rows = text.split('id="incident-rows"')[1].split("</tbody>")[0]
    assert rows.index("Possible HTTP Command and Control") < rows.index("Repeated Connections to an External Host")
    critical = text.split('id="critical"')[1].split('id="incidents"')[0]
    assert "Unusual Data Upload" not in critical
    assert "Acknowledged Scan Noise" not in critical
    health = client.get("/health")
    assert health.json() == {"status": "ok", "demo": True, "auth": "off"}
    login = client.get("/login")
    assert "Practice mode" in login.text


def test_sort_and_escaping_and_secrets_stay_off_the_page():
    def provider(sort, direction):
        now = int(time.time() * 1000)
        raw = demo_raw(now)
        raw["incidents"].append(
            {
                "id": "xss",
                "title": "<script>alert(1)</script>",
                "aiaScore": 10,
                "createdAt": now,
                "breachDevices": [{"hostname": "xss-host"}],
            }
        )
        return build_dashboard(raw, now, UI, sort, direction, demo=True)

    app = create_app(_settings(entra_client_secret="super-secret-value"), provider=provider)
    client = TestClient(app)
    page = client.get("/?sort=device&dir=asc")
    assert "<script>alert(1)</script>" not in page.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text
    assert "super-secret-value" not in page.text
    rows = page.text.split('id="incident-rows"')[1].split("</tbody>")[0]
    assert rows.index("cityhall-pc-14") < rows.index("wwtp-plc-01")
    junk = client.get("/?sort=<script>&dir=sideways")
    assert "<script>" not in junk.text.split('id="incident-rows"')[0]


def test_sign_in_is_required_when_entra_is_configured():
    settings = _settings(
        demo_mode=True,
        entra_tenant_id="tenant",
        entra_client_id="client",
        entra_client_secret="super-secret-value",
        entra_allowed_group_id="group-id",
    )
    client = TestClient(create_app(settings))
    home = client.get("/", follow_redirects=False)
    assert home.status_code == 303
    assert home.headers["location"] == "/login"
    login = client.get("/login")
    assert "Sign in with Microsoft" in login.text
    assert "super-secret-value" not in login.text
    denied = client.get("/access-denied")
    assert denied.status_code == 403
    assert "not in the City of Newport IT security group" in denied.text


def test_live_mode_without_settings_explains_what_is_missing():
    settings = _settings(demo_mode=False, session_secret="demo-only-not-for-production")
    client = TestClient(create_app(settings))
    page = client.get("/")
    assert page.status_code == 503
    assert "Microsoft sign-in" in page.text
    assert "DARKTRACE_CLIENT_ID" in page.text
    assert client.get("/health").json()["status"] == "ok"
