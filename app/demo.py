"""Practice alerts for the City of Newport. Nothing here is from Darktrace."""

from __future__ import annotations

from datetime import timedelta


def _ago(now_ms: int, **delta) -> int:
    return now_ms - int(timedelta(**delta).total_seconds() * 1000)


def demo_raw(now_ms: int) -> dict:
    """Realistic shapes, using the same fields the live parsers understand."""
    return {
        "incidents": [
            {
                "id": "aaaaaaaa-1111-4000-8000-000000000001",
                "title": "Possible HTTP Command and Control",
                "summariser": "HttpAgentSummary",
                "aiaScore": 94,
                "createdAt": _ago(now_ms, hours=2),
                "acknowledged": False,
                "category": "critical",
                "breachDevices": [
                    {"hostname": "cityhall-pc-14", "ip": "10.20.14.14", "did": 14014}
                ],
                "summary": "A City Hall PC connected to a rare external host without a normal browser.",
            },
            {
                "id": "bbbbbbbb-2222-4000-8000-000000000002",
                "title": "Possible Hijack of Microsoft 365 Account",
                "summariser": "SaasHijackSummary",
                "aiaScore": 63,
                "createdAt": _ago(now_ms, hours=5),
                "acknowledged": False,
                "breachDevices": [
                    {
                        "hostname": "SaaS::Office365: finance.clerk@newportoregon.gov",
                        "ip": "198.51.100.23",
                    }
                ],
                "summary": "The finance mailbox signed in from an unusual location and read payroll mail.",
            },
            {
                "id": "cccccccc-3333-4000-8000-000000000003",
                "title": "Unusual Data Upload",
                "summariser": "UploadSummary",
                "aiaScore": 88,
                "createdAt": _ago(now_ms, hours=30),
                "acknowledged": False,
                "breachDevices": [{"hostname": "police-mdt-07", "ip": "10.30.7.7"}],
            },
            {
                "id": "dddddddd-4444-4000-8000-000000000004",
                "title": "Unusual SaaS Login",
                "summariser": "SaasLoginSummary",
                "aiaScore": 41,
                "createdAt": _ago(now_ms, days=3),
                "acknowledged": False,
                "breachDevices": [{"hostname": "library-circ-02", "ip": "10.40.2.2"}],
            },
            {
                "id": "eeeeeeee-5555-4000-8000-000000000005",
                "title": "Repeated Connections to an External Host",
                "summariser": "BeaconSummary",
                "aiaScore": 22,
                "createdAt": _ago(now_ms, hours=6),
                "acknowledged": False,
                "breachDevices": [{"hostname": "wwtp-plc-01", "ip": "10.50.1.10"}],
                "summary": "The wastewater plant PLC kept calling an outside address.",
            },
            {
                "id": "ffffffff-6666-4000-8000-000000000006",
                "title": "Acknowledged Scan Noise",
                "summariser": "ScanSummary",
                "aiaScore": 96,
                "createdAt": _ago(now_ms, hours=1),
                "acknowledged": True,
                "breachDevices": [{"hostname": "noc-pc-01", "ip": "10.1.1.5"}],
            },
            {
                "id": "99999999-7777-4000-8000-000000000007",
                "title": "Old Critical",
                "aiaScore": 99,
                "createdAt": _ago(now_ms, days=8),
                "acknowledged": False,
                "breachDevices": [{"hostname": "old-archive-pc"}],
            },
        ],
        "incidents_error": None,
        "breaches": [
            {
                "pbid": 1001,
                "score": 0.91,
                "time": _ago(now_ms, hours=1),
                "acknowledged": False,
                "model": {"then": {"name": "Device / Suspicious Domain"}},
                "device": {"hostname": "cityhall-pc-14", "ip": "10.20.14.14", "did": 14014},
            },
            {
                "pbid": 1002,
                "score": 0.22,
                "time": _ago(now_ms, hours=3),
                "acknowledged": False,
                "model": {"then": {"name": "Anomalous Connection"}},
                "device": {"hostname": "wwtp-hmi-01", "ip": "10.50.1.20"},
            },
            {
                "pbid": 1003,
                "score": 0.18,
                "time": _ago(now_ms, hours=4),
                "acknowledged": False,
                "model": {"then": {"name": "Compromise::Watched Domain"}},
                "device": {"hostname": "scadom-gw-01", "ip": "10.50.8.8"},
            },
            {
                "pbid": 1004,
                "score": 0.35,
                "time": _ago(now_ms, hours=6),
                "acknowledged": False,
                "model": {"then": {"name": "OT / Anomalous PLC Command"}},
                "device": {"hostname": "utility-eng-02", "ip": "10.50.4.4"},
            },
            {
                "pbid": 1005,
                "score": 0.27,
                "time": _ago(now_ms, hours=2),
                "acknowledged": False,
                "model": {"then": {"name": "SaaS / Compromise / Office 365 Account Hijack"}},
                "device": {
                    "hostname": "SaaS::Office365: ap.clerk@newportoregon.gov",
                    "ip": "203.0.113.10",
                },
            },
            {
                "pbid": 1006,
                "score": 0.64,
                "time": _ago(now_ms, hours=5),
                "acknowledged": True,
                "model": {"then": {"name": "Unusual External Destination"}},
                "device": {"hostname": "library-circ-02", "ip": "10.40.2.2"},
            },
            {
                "pbid": 7001,
                "score": 0.44,
                "time": _ago(now_ms, hours=12),
                "acknowledged": False,
                "model": {
                    "then": {
                        "name": "Device / Anomalous File Download",
                        "actions": {
                            "alert": True,
                            "antigena": {"action": "quarantine", "duration": 3600},
                        },
                    }
                },
                "device": {"hostname": "works-laptop-09", "ip": "10.22.9.9"},
            },
            {
                "pbid": 1008,
                "score": 0.82,
                "time": _ago(now_ms, days=3),
                "acknowledged": False,
                "model": {"then": {"name": "Device / New User Agent"}},
                "device": {"hostname": "police-mdt-02", "ip": "10.30.2.2"},
            },
            {
                "pbid": 1009,
                "score": 0.15,
                "time": _ago(now_ms, days=2),
                "acknowledged": False,
                "model": {"then": {"name": "Device / Unusual DNS"}},
                "device": {"hostname": "finance-printer-01", "ip": "10.21.1.40"},
            },
            {
                "pbid": 1999,
                "score": 0.99,
                "time": _ago(now_ms, days=8),
                "acknowledged": False,
                "model": {"then": {"name": "Ancient Breach"}},
                "device": {"hostname": "retired-pc"},
            },
        ],
        "breaches_error": None,
        "antigena": [
            {
                "codeid": 501,
                "pbid": 7001,
                "action": "quarantine",
                "label": "Quarantine device",
                "ip": "10.22.9.9",
                "hostname": "works-laptop-09",
                "score": 0.44,
                "start": _ago(now_ms, hours=5),
                "expires": _ago(now_ms, hours=-1),
                "blocked": True,
                "active": True,
                "cleared": False,
            },
            {
                "codeid": 502,
                "pbid": 7002,
                "action": "quarantine",
                "label": "Quarantine device",
                "ip": "10.60.4.4",
                "hostname": "parks-pc-04",
                "score": 0.12,
                "model": "Antigena::Network::Quarantine",
                "start": _ago(now_ms, hours=1),
                "expires": _ago(now_ms, hours=-2),
                "blocked": True,
                "active": True,
                "cleared": False,
            },
            {
                "codeid": 503,
                "pbid": 1008,
                "action": "quarantine",
                "label": "Cleared quarantine",
                "hostname": "police-mdt-02",
                "score": 0.2,
                "start": _ago(now_ms, days=3),
                "expires": _ago(now_ms, days=2),
                "blocked": False,
                "active": False,
                "cleared": True,
            },
        ],
        "antigena_error": None,
        "email": {
            "action_summary": {"held": 7, "actioned": 3, "released": 2},
            "dash_stats": {
                "threats": [
                    {"name": "Credential phishing", "count": 4},
                    {"name": "Invoice fraud", "count": 2},
                    {"name": "Malware link", "count": 1},
                ]
            },
            "search": {
                "emails": [
                    {
                        "threat": "Credential phishing",
                        "action": "hold",
                        "subject": "Payroll change this afternoon",
                    }
                ]
            },
            "user_anomaly": None,
            "error": None,
        },
        "dmarc": {
            "product_found": True,
            "domains": {
                "domains": [
                    {"domain": "newportoregon.gov", "policy": "quarantine", "compliance": 96.2},
                    {"domain": "ci.newport.or.us", "policy": "none", "compliance": 71},
                ]
            },
            "sources": {
                "sources": [
                    {"sender": "invoices-mail.example.net", "new": True, "messages": 14},
                    {"sender": "council-docs.example.org", "new": False, "messages": 40},
                ]
            },
            "error": None,
        },
        "health": {
            "status": {
                "version": "7.2.14",
                "hostname": "dt-30624-01",
                "time": _ago(now_ms, minutes=1),
                "excessTraffic": False,
                "probes": {
                    "Probe1": {
                        "hostname": "cityhall-vsensor",
                        "type": "vSensor",
                        "time": _ago(now_ms, minutes=3),
                        "load": 22,
                        "networkInterfacesState_eth0": "up",
                    },
                    "Probe2": {
                        "hostname": "wwtp-probe",
                        "type": "probe",
                        "time": _ago(now_ms, minutes=4),
                        "load": 41,
                        "networkInterfacesState_eth0": "up",
                    },
                },
            },
            "csensor_stats": {
                "bandwidth": [{"timems": _ago(now_ms, minutes=5), "kb": 84211}]
            },
            "sensor_status": {
                "hostname": "csensor-cloud",
                "version": "2.4.1",
                "sensors": [
                    {
                        "hostname": "parks-laptop-csensor",
                        "type": "cSensor",
                        "status": "ok",
                        "lastSeen": _ago(now_ms, minutes=2),
                    }
                ],
            },
            "error": None,
        },
        "notices": [],
        "fatal": None,
    }
