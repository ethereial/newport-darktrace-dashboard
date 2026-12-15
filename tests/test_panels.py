"""Email, DMARC, health, product choice, group checks, and the response cache."""

import logging
from datetime import datetime, timezone

from app.authz import decide_membership
from app.config import DEMO_SESSION_SECRET, configuration_problems
from app.demo import demo_raw
from app.logic import (
    build_dashboard,
    choose_products,
    parse_dmarc,
    parse_email,
    parse_health,
    product_request_id,
)
from app.redact import RedactFilter, redact_text
from app.service import Cached, build_provider
from tests.helpers import UI, make_settings as _settings

NOW = int(datetime(2026, 12, 15, 18, 0, tzinfo=timezone.utc).timestamp() * 1000)


def test_demo_dashboard_covers_every_panel():
    dashboard = build_dashboard(demo_raw(NOW), NOW, UI, demo=True)
    titles = {item.title for item in dashboard.critical}
    assert titles == {
        "Possible HTTP Command and Control",
        "Possible Hijack of Microsoft 365 Account",
        "Repeated Connections to an External Host",
        "Anomalous Connection",
        "Compromise::Watched Domain",
        "OT / Anomalous PLC Command",
        "SaaS / Compromise / Office 365 Account Hijack",
        "Device / Anomalous File Download",
        "Quarantine device",
    }
    assert "Acknowledged Scan Noise" not in titles
    assert "Unusual Data Upload" not in titles
    assert "Old Critical" not in {item.title for item in dashboard.incidents}
    assert "Ancient Breach" not in {item.title for item in dashboard.breaches_7d}
    assert (dashboard.bands_24h.high, dashboard.bands_24h.medium, dashboard.bands_24h.low) == (1, 1, 5)
    assert (dashboard.bands_7d.high, dashboard.bands_7d.medium, dashboard.bands_7d.low) == (2, 1, 6)
    assert dashboard.email.held == 7
    assert dashboard.email.actioned == 3
    assert [row.name for row in dashboard.email.threats] == [
        "Credential phishing",
        "Invoice fraud",
        "Malware link",
    ]
    assert dashboard.dmarc.domains[0].name == "newportoregon.gov"
    assert dashboard.dmarc.domains[0].policy == "quarantine"
    assert dashboard.dmarc.domains[0].compliance == "96%"
    assert dashboard.dmarc.new_senders[0].name == "invoices-mail.example.net"
    assert dashboard.health.hostname == "dt-30624-01"
    assert dashboard.health.version == "7.2.14"
    assert "PST" in dashboard.health.last_data
    assert any(row.name == "cityhall-vsensor" for row in dashboard.health.sensors)
    assert any(row.name == "cSensor traffic" for row in dashboard.health.sensors)
    assert dashboard.top_devices[0].count == 2
    assert {row.name for row in dashboard.top_accounts} >= {
        "finance.clerk@newportoregon.gov",
        "ap.clerk@newportoregon.gov",
    }
    linked = next(item for item in dashboard.incidents if item.title == "Possible HTTP Command and Control")
    assert linked.link.endswith("#aiaincidentevent/aaaaaaaa-1111-4000-8000-000000000001")


def test_email_dmarc_and_health_degrade_when_missing():
    email = parse_email({"action_summary": None, "dash_stats": None, "search": None, "user_anomaly": None, "error": "HTTP 404"})
    assert email.available is False
    assert "not available" in email.message.lower() or "404" in email.message
    dmarc = parse_dmarc({"product_found": False})
    assert dmarc.available is False
    assert "No DMARC product" in dmarc.message
    failed = parse_dmarc(
        {"product_found": True, "domains": None, "sources": None, "error": "Darktrace returned HTTP 404"}
    )
    assert failed.available is False
    assert "404" in failed.message
    health = parse_health({"status": None, "csensor_stats": None, "sensor_status": None, "error": "offline"})
    assert health.available is False
    odd = parse_email(
        {
            "action_summary": {"held": 2},
            "dash_stats": None,
            "search": {"emails": [{"threat": "Malware link"}, {"threat": "Malware link"}]},
            "user_anomaly": None,
            "error": None,
        }
    )
    assert odd.held == 2
    assert odd.threats[0].name == "Malware link"
    assert odd.threats[0].count == 2


def test_health_string_times_and_down_sensors():
    health = parse_health(
        {
            "status": {
                "version": "6.1",
                "hostname": "master-a",
                "time": "2026-12-15 16:00",
                "excessTraffic": True,
                "probes": {
                    "Probe1": {
                        "hostname": "edge",
                        "type": "vSensor",
                        "time": "2026-12-15 15:00:00",
                        "networkInterfacesState_eth0": "down",
                    }
                },
            }
        }
    )
    assert health.available is True
    assert health.traffic.startswith("High")
    assert health.sensors[0].state == "Down"
    assert "PST" in health.last_data


def test_product_ids_prefer_the_instance_id():
    products = [
        {
            "productId": "uuid-net",
            "accessId": "dt-30624-01-threat-visualiser-instance",
            "name": "dt-30624-01",
        },
        {"productId": "uuid-dmarc", "accessId": "dt-30624-01-dmarc", "name": "DMARC"},
        {"productId": "uuid-mail", "accessId": "dt-30624-01-email", "name": "email"},
        {"productId": "uuid-cs", "accessId": "dt-30624-01-csensor", "name": "cSensor"},
    ]
    chosen = choose_products(products, _settings())
    assert chosen.network_id == "dt-30624-01-threat-visualiser-instance"
    assert chosen.dmarc_id == "dt-30624-01-dmarc"
    assert chosen.email_id == "dt-30624-01-email"
    assert chosen.csensor_id == "dt-30624-01-csensor"
    assert product_request_id({"productId": "uuid-only", "name": "plain"}) == "uuid-only"
    override = choose_products(products, _settings(darktrace_dmarc_access_id="custom-dmarc"))
    assert override.dmarc_id == "custom-dmarc"


def test_group_membership_decisions():
    group = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    assert decide_membership([group.upper()], None, group) == "allow"
    assert decide_membership([], True, group) == "allow"
    assert decide_membership([group], False, "other-group") == "deny"
    assert decide_membership(None, False, group) == "deny"
    assert decide_membership(None, None, group) == "config_error"
    assert decide_membership([], None, group) == "deny"


def test_logs_do_not_keep_secrets():
    text = redact_text(
        'POST token client_secret=super-secret-value Authorization: Bearer abc.def.ghi '
        '{"access_token": "tok-live"} code=authcode'
    )
    assert "super-secret-value" not in text
    assert "abc.def" not in text
    assert "tok-live" not in text
    assert "authcode" not in text
    record = logging.LogRecord("app", logging.INFO, "", 0, "header %s", ("Bearer abc.def.ghi",), None)
    assert RedactFilter().filter(record) is True
    assert "abc.def" not in record.args[0]


def test_cache_expires_and_does_not_store_errors():
    calls = {"n": 0}

    def loader():
        calls["n"] += 1
        return "ok"

    now = {"t": 0.0}
    cache = Cached(loader, 60, clock=lambda: now["t"])
    assert cache.get() == "ok"
    now["t"] = 59
    assert cache.get() == "ok"
    assert calls["n"] == 1
    now["t"] = 60
    assert cache.get() == "ok"
    assert calls["n"] == 2

    def flaky():
        calls["n"] += 1
        if calls["n"] == 3:
            raise RuntimeError("nope")
        return "again"

    calls["n"] = 2
    flaky_cache = Cached(flaky, 60, clock=lambda: 0)
    try:
        flaky_cache.get()
    except RuntimeError:
        pass
    else:
        raise AssertionError("expected the loader to fail")
    assert flaky_cache.get() == "again"


def test_demo_mode_does_not_build_a_live_client():
    provider = build_provider(_settings(demo_mode=True, darktrace_client_id="should-not-be-used"))
    assert provider.__class__.__name__ == "DemoSource"


def test_live_mode_reports_missing_settings():
    problems = configuration_problems(
        _settings(
            demo_mode=False,
            session_secret=DEMO_SESSION_SECRET,
            app_base_url="http://127.0.0.1:8080",
        )
    )
    assert any("Microsoft" in item for item in problems)
    assert any("Darktrace" in item for item in problems)
    assert any("SESSION_SECRET" in item for item in problems)
    assert configuration_problems(_settings(demo_mode=True)) == []
