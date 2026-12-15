"""Scoring, time windows, and the critical-now rules."""

from datetime import datetime, timezone

from app.logic import (
    REASON_HIJACK,
    REASON_OT,
    REASON_RESPONSE,
    REASON_SCORE,
    analyst_score,
    band_name,
    build_dashboard,
    format_pacific,
    model_score,
)

NOW = int(datetime(2026, 12, 15, 20, 0, tzinfo=timezone.utc).timestamp() * 1000)
UI = "https://dt-30624-01.ui.darktrace.com"


def _hours(hours: float) -> int:
    return NOW - int(hours * 3600 * 1000)


def _dashboard(incidents=None, breaches=None, antigena=None):
    return build_dashboard(
        {
            "incidents": incidents or [],
            "breaches": breaches or [],
            "antigena": antigena or [],
        },
        NOW,
        UI,
    )


def _incident(title, score, hours_ago, host="pc-1", **extra):
    record = {
        "id": extra.pop("id", "11111111-1111-4000-8000-000000000001"),
        "title": title,
        "aiaScore": score,
        "createdAt": _hours(hours_ago),
        "acknowledged": extra.pop("acknowledged", False),
        "breachDevices": [{"hostname": host}],
    }
    record.update(extra)
    return record


def _breach(name, score, hours_ago, host="pc-1", **extra):
    record = {
        "pbid": extra.pop("pbid", 10),
        "score": score,
        "time": _hours(hours_ago),
        "acknowledged": extra.pop("acknowledged", False),
        "model": {"then": {"name": name}},
        "device": {"hostname": host},
    }
    record.update(extra)
    return record


def test_model_scores_are_fractions_and_band_on_a_hundred_point_scale():
    assert model_score(0.49) == 49
    assert model_score(0.50) == 50
    assert model_score(0.79) == 79
    assert model_score(0.80) == 80
    assert model_score(1) == 100
    assert model_score(0) == 0
    assert model_score("0.64") == 64
    assert model_score(79) == 79
    assert model_score(80) == 80
    assert model_score(79.5) == 80
    assert model_score(None) is None
    assert band_name(49) == "low"
    assert band_name(50) == "medium"
    assert band_name(79) == "medium"
    assert band_name(80) == "high"


def test_analyst_score_is_already_out_of_one_hundred():
    assert analyst_score({"aiaScore": 80}) == 80
    assert analyst_score({"aiaScore": 79.4}) == 79
    assert analyst_score({"aiaScore": 1}) == 1
    assert analyst_score({"score": 0.8}) == 80


def test_high_analyst_score_is_critical_and_a_low_one_is_not():
    high = _dashboard(incidents=[_incident("Command and control", 80, 1)])
    low = _dashboard(incidents=[_incident("Odd login", 79, 1)])
    assert [item.title for item in high.critical] == ["Command and control"]
    assert high.critical[0].reasons == [REASON_SCORE]
    assert low.critical == []
    assert low.incidents[0].title == "Odd login"


def test_saas_and_office_365_hijacks_are_critical_at_any_score():
    dashboard = _dashboard(
        incidents=[
            _incident(
                "Possible Hijack of Microsoft 365 Account",
                12,
                2,
                host="SaaS::Office365: finance.clerk@newportoregon.gov",
                summariser="SaasHijackSummary",
            ),
            _incident("Unusual SaaS Login", 70, 2, host="library-circ-02"),
            _incident("Password spray", 40, 2, host="SaaS::AzureActiveDirectory: user@newportoregon.gov"),
        ],
        breaches=[
            _breach(
                "SaaS / Compromise / Office 365 Account Hijack",
                0.15,
                3,
                host="SaaS::Office365: ap.clerk@newportoregon.gov",
            ),
            _breach("SaaS / Access / Password Spray", 0.4, 3, host="SaaS::Okta: ops@newportoregon.gov"),
            _breach("Account Hijack", 0.9, 1, host="plant-pc"),
        ],
    )
    titles = {item.title for item in dashboard.critical}
    assert "Possible Hijack of Microsoft 365 Account" in titles
    assert "SaaS / Compromise / Office 365 Account Hijack" in titles
    assert "Unusual SaaS Login" not in titles
    assert "SaaS / Access / Password Spray" not in titles
    assert "Account Hijack" not in titles
    hijack = next(item for item in dashboard.critical if "Microsoft 365" in item.title)
    assert REASON_HIJACK in hijack.reasons
    assert hijack.score == 12


def test_ot_and_scada_hosts_and_model_names_are_critical():
    dashboard = _dashboard(
        incidents=[_incident("Repeated calls", 5, 1, host="WWTP-plc-01")],
        breaches=[
            _breach("Anomalous Connection", 0.1, 2, host="scadom-gw-01"),
            _breach("OT / Anomalous PLC Command", 0.2, 2, host="utility-eng-02"),
            _breach("Device::AttackandReconTools", 0.2, 2, host="photo-pc"),
        ],
    )
    titles = {item.title for item in dashboard.critical}
    assert titles == {
        "Repeated calls",
        "Anomalous Connection",
        "OT / Anomalous PLC Command",
    }
    assert all(REASON_OT in item.reasons for item in dashboard.critical)


def test_antigena_and_respond_actions_are_critical_even_when_the_score_is_low():
    dashboard = _dashboard(
        breaches=[
            _breach(
                "Device / Anomalous File Download",
                0.18,
                4,
                host="works-laptop-09",
                model={
                    "then": {
                        "name": "Device / Anomalous File Download",
                        "actions": {"antigena": {}},
                    }
                },
            ),
            _breach("Antigena::Network::Quarantine", 0.1, 1, host="parks-pc-04"),
        ],
        antigena=[
            {
                "action": "quarantine",
                "label": "Quarantine device",
                "hostname": "still-active",
                "score": 0.05,
                "pbid": 77,
                "start": _hours(48),
                "expires": _hours(-2),
                "active": True,
                "blocked": True,
                "cleared": False,
            },
            {
                "action": "quarantine",
                "label": "Old cleared action",
                "hostname": "old-host",
                "start": _hours(72),
                "cleared": True,
                "active": False,
            },
        ],
    )
    titles = [item.title for item in dashboard.critical]
    assert "Device / Anomalous File Download" not in titles
    assert "Antigena::Network::Quarantine" in titles
    assert "Quarantine device" in titles
    assert "Old cleared action" not in titles
    action = next(item for item in dashboard.critical if item.title == "Quarantine device")
    assert action.reasons == [REASON_RESPONSE]
    assert action.kind == "RESPOND"
    assert action.score == 5


def test_nonempty_antigena_object_counts_and_empty_object_does_not():
    filled = _breach(
        "Device / Anomalous File Download",
        0.2,
        1,
        model={
            "then": {
                "name": "Device / Anomalous File Download",
                "actions": {"antigena": {"action": "quarantine", "duration": 1000}},
            }
        },
    )
    dashboard = _dashboard(breaches=[filled])
    assert dashboard.critical[0].reasons == [REASON_RESPONSE]


def test_acknowledged_and_old_items_stay_off_the_critical_wall():
    dashboard = _dashboard(
        incidents=[
            _incident("Handled", 96, 1, acknowledged=True),
            _incident("Yesterday's high score", 90, 30),
            _incident("Too old", 99, 24 * 8),
        ],
        breaches=[_breach("Device / Suspicious Domain", 0.95, 1)],
    )
    assert dashboard.critical == []
    titles = [item.title for item in dashboard.incidents]
    assert "Handled" in titles
    assert "Yesterday's high score" in titles
    assert "Too old" not in titles
    assert dashboard.bands_24h.high == 1
    assert dashboard.bands_7d.high == 1


def test_score_bands_count_the_whole_window():
    dashboard = _dashboard(
        breaches=[
            _breach("High today", 0.8, 2, pbid=1),
            _breach("Medium today", 0.5, 3, pbid=2),
            _breach("Low today", 0.2, 4, pbid=3),
            _breach("High this week", 91, 48, pbid=4),
            _breach("Ancient", 0.99, 24 * 9, pbid=5),
        ]
    )
    assert (dashboard.bands_24h.high, dashboard.bands_24h.medium, dashboard.bands_24h.low) == (1, 1, 1)
    assert (dashboard.bands_7d.high, dashboard.bands_7d.medium, dashboard.bands_7d.low) == (2, 1, 1)


def test_incidents_sort_by_score_time_and_device():
    incidents = [
        _incident("Middle", 50, 5, host="zeta", id="aaaaaaaa-aaaa-4000-8000-000000000010"),
        _incident("Highest", 90, 2, host="alpha", id="aaaaaaaa-aaaa-4000-8000-000000000011"),
        _incident("Lowest", 10, 1, host="mu", id="aaaaaaaa-aaaa-4000-8000-000000000012"),
    ]
    by_score = _dashboard(incidents=incidents)
    assert [item.title for item in by_score.incidents] == ["Highest", "Middle", "Lowest"]
    by_time = build_dashboard(
        {"incidents": incidents, "breaches": [], "antigena": []},
        NOW,
        UI,
        sort="time",
        direction="asc",
    )
    assert [item.title for item in by_time.incidents] == ["Middle", "Highest", "Lowest"]
    by_device = build_dashboard(
        {"incidents": incidents, "breaches": [], "antigena": []},
        NOW,
        UI,
        sort="device",
        direction="asc",
    )
    assert [item.device for item in by_device.incidents] == ["alpha", "mu", "zeta"]


def test_links_use_the_darktrace_ui_and_keep_a_returned_fragment():
    dashboard = _dashboard(
        incidents=[
            _incident(
                "Linked",
                10,
                1,
                incidentEventUrl="https://old.example/saas#aiaincidentevent/aaaaaaaa-1111-4000-8000-000000000009",
                id="aaaaaaaa-1111-4000-8000-000000000009",
            )
        ],
        breaches=[_breach("Device / Suspicious Domain", 0.2, 1, pbid=53001)],
    )
    assert dashboard.incidents[0].link == (
        "https://dt-30624-01.ui.darktrace.com/saas#aiaincidentevent/aaaaaaaa-1111-4000-8000-000000000009"
    )
    assert dashboard.breaches_24h[0].link == "https://dt-30624-01.ui.darktrace.com/#modelbreach/53001"


def test_times_are_pacific():
    moment = datetime(2026, 12, 15, 8, 48, tzinfo=timezone.utc)
    assert format_pacific(int(moment.timestamp() * 1000)) == "Dec 15, 2026, 12:48 AM PST"


def test_top_devices_and_accounts_count_the_week():
    dashboard = _dashboard(
        incidents=[
            _incident("One", 10, 2, host="cityhall-pc-14"),
            _incident(
                "Hijack mail",
                10,
                2,
                host="SaaS::Office365: finance.clerk@newportoregon.gov",
                id="aaaaaaaa-aaaa-4000-8000-000000000020",
            ),
        ],
        breaches=[
            _breach("Device / Suspicious Domain", 0.2, 3, host="cityhall-pc-14", pbid=2),
        ],
    )
    assert dashboard.top_devices[0].name == "cityhall-pc-14"
    assert dashboard.top_devices[0].count == 2
    assert any(row.name == "finance.clerk@newportoregon.gov" for row in dashboard.top_accounts)
