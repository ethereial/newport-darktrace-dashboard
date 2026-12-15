"""Turn Darktrace JSON into the panels on the wall.

Scores, time windows, and the critical-now rules live here so they can be
tested without the network. Model-breach scores from Darktrace are fractions
(0.80 means 80). AI Analyst aiaScore values are already out of 100.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from zoneinfo import ZoneInfo

PACIFIC = ZoneInfo("America/Los_Angeles")
DAY_MS = 24 * 60 * 60 * 1000
WEEK_MS = 7 * DAY_MS
FUTURE_SKEW_MS = 5 * 60 * 1000

REASON_SCORE = "AI Analyst score 80 or higher"
REASON_HIJACK = "Microsoft 365 or SaaS account hijack"
REASON_OT = "OT or SCADA activity"
REASON_RESPONSE = "Antigena or RESPOND action"

_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_OT_MODEL = re.compile(
    r"(?i)(?:\bot\s*/|\bot::|darktrace\s*/\s*ot|\bscada\b|\bics\b|\bplc\b|"
    r"operational technology|industrial control)"
)
_RESPONSE = re.compile(r"(?i)\bantigena\b|\brespond\b")
_SAAS = re.compile(
    r"(?i)(\bsaas\b|office\s*365|office365|\bo365\b|microsoft\s*365|\bm365\b|"
    r"azure\s*active\s*directory|azureactivedirectory|azure\s*ad|\bentra\b|"
    r"google workspace|\bzoom\b|\bokta\b|\bsalesforce\b|\bdropbox\b|"
    r"\bsharepoint\b|exchange online)"
)
_HIJACK = re.compile(
    r"(?i)(account\s*hijack|hijack(?:ed|ing)?|account\s*takeover|account\s*compromise)"
)
_HELD_KEYS = {"held", "hold", "onhold", "heldcount", "holds", "messagesheld"}
_ACTION_KEYS = {"actioned", "actionedcount", "blocked", "actioncount"}
_PRODUCT_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,200}$")


@dataclass
class Alert:
    kind: str
    title: str
    score: int | None
    score_label: str
    time_ms: int | None
    time_label: str
    device: str
    reasons: list[str]
    link: str | None
    acknowledged: bool
    band: str


@dataclass
class Bands:
    high: int = 0
    medium: int = 0
    low: int = 0

    @property
    def total(self) -> int:
        return self.high + self.medium + self.low


@dataclass
class CountRow:
    name: str
    count: int
    width: int


@dataclass
class EmailPanel:
    available: bool
    message: str
    held: int | None
    actioned: int | None
    threats: list[CountRow] = field(default_factory=list)


@dataclass
class DomainRow:
    name: str
    policy: str
    compliance: str


@dataclass
class SenderRow:
    name: str
    detail: str


@dataclass
class DmarcPanel:
    available: bool
    message: str
    domains: list[DomainRow] = field(default_factory=list)
    new_senders: list[SenderRow] = field(default_factory=list)


@dataclass
class SensorRow:
    name: str
    kind: str
    state: str
    last_label: str


@dataclass
class HealthPanel:
    available: bool
    message: str
    version: str
    hostname: str
    last_data: str
    traffic: str
    sensors: list[SensorRow] = field(default_factory=list)


@dataclass
class ChosenProducts:
    network_id: str
    email_id: str | None
    dmarc_id: str | None
    csensor_id: str | None


@dataclass
class Dashboard:
    demo: bool
    generated_label: str
    notices: list[str]
    critical: list[Alert]
    incidents: list[Alert]
    incident_total: int
    incident_message: str
    bands_24h: Bands
    bands_7d: Bands
    breach_message: str
    breaches_24h: list[Alert]
    breaches_7d: list[Alert]
    top_devices: list[CountRow]
    top_accounts: list[CountRow]
    email: EmailPanel
    dmarc: DmarcPanel
    health: HealthPanel


def half_up(value: float) -> int:
    return int(math.floor(value + 0.5))


def as_float(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def model_score(value: Any) -> int | None:
    """Darktrace model-breach scores are 0–1. Values above 1 are already percents."""
    number = as_float(value)
    if number is None:
        return None
    if number <= 1:
        number *= 100
    return half_up(number)


def analyst_score(record: dict) -> int | None:
    """AI Analyst aiaScore is already 0–100. A 1 is 1, not 100."""
    if "aiaScore" in record:
        number = as_float(record.get("aiaScore"))
        if number is None:
            return None
        return half_up(number)
    if "score" in record:
        return model_score(record.get("score"))
    return None


def band_name(score: int) -> str:
    if score >= 80:
        return "high"
    if score >= 50:
        return "medium"
    return "low"


def format_pacific(epoch_ms: int | None) -> str:
    if not epoch_ms:
        return "Unknown time"
    moment = datetime.fromtimestamp(epoch_ms / 1000, PACIFIC)
    hour = moment.strftime("%I").lstrip("0") or "12"
    return f"{moment.strftime('%b')} {moment.day}, {moment.year}, {hour}:{moment.strftime('%M %p %Z')}"


def parse_time_ms(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if number > 10_000_000_000:
            return int(number)
        if number > 1_000_000_000:
            return int(number * 1000)
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.isdigit():
            return parse_time_ms(int(text))
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S"):
            try:
                parsed = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
                return int(parsed.timestamp() * 1000)
            except ValueError:
                continue
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return int(parsed.timestamp() * 1000)
    return None


def in_window(time_ms: int | None, now_ms: int, window_ms: int) -> bool:
    if time_ms is None:
        return False
    return now_ms - window_ms <= time_ms <= now_ms + FUTURE_SKEW_MS


def model_name(record: dict) -> str:
    if isinstance(record.get("modelName"), str) and record["modelName"].strip():
        return record["modelName"].strip()
    model = record.get("model")
    if isinstance(model, str) and model.strip():
        return model.strip()
    if isinstance(model, dict):
        for key in ("then", "now"):
            version = model.get(key)
            if isinstance(version, dict) and isinstance(version.get("name"), str):
                return version["name"].strip()
        if isinstance(model.get("name"), str):
            return model["name"].strip()
    return ""


def related_model_names(record: dict) -> list[str]:
    names: list[str] = []
    for item in record.get("relatedBreaches") or []:
        if isinstance(item, dict) and isinstance(item.get("modelName"), str):
            names.append(item["modelName"])
    return names


def _pretty_service(name: str) -> str:
    key = re.sub(r"[^a-z0-9]", "", name.lower())
    return {
        "office365": "Office 365",
        "microsoft365": "Microsoft 365",
        "azureactivedirectory": "Azure AD",
        "azuread": "Azure AD",
        "googleworkspace": "Google Workspace",
        "zoom": "Zoom",
    }.get(key, name)


def device_label(hostname: str | None, ip: str | None = None) -> str:
    host = (hostname or "").strip()
    match = re.match(r"(?i)^saas::([^:]+):\s*(.+)$", host)
    if match:
        return f"{_pretty_service(match.group(1))} · {match.group(2).strip()}"
    if host:
        return host
    if ip:
        return ip
    return "Unknown device"


def emails_in(*texts: str | None) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for text in texts:
        for match in _EMAIL.findall(text or ""):
            key = match.lower()
            if key not in seen:
                seen.add(key)
                found.append(match)
    return found


def is_account_hijack(texts: list[str]) -> bool:
    blob = " ".join(text for text in texts if text)
    if not blob:
        return False
    saas = bool(_SAAS.search(blob) or "saas::" in blob.lower())
    return saas and bool(_HIJACK.search(blob))


def is_ot(hostnames: list[str | None], names: list[str]) -> bool:
    for host in hostnames:
        lowered = (host or "").lower()
        if "scadom" in lowered or "wwtp" in lowered:
            return True
    return any(name and _OT_MODEL.search(name) for name in names)


def has_response_action(record: dict) -> bool:
    name = model_name(record)
    if name and _RESPONSE.search(name):
        return True
    model = record.get("model")
    versions = []
    if isinstance(model, dict):
        versions.extend([model.get("then"), model.get("now"), model])
    for version in versions:
        if not isinstance(version, dict):
            continue
        actions = version.get("actions")
        if not isinstance(actions, dict):
            continue
        antigena = actions.get("antigena")
        if isinstance(antigena, str) and antigena.strip():
            return True
        if isinstance(antigena, dict) and any(
            antigena.get(key) for key in ("action", "duration", "threshold", "label")
        ):
            return True
    return False


def action_is_active(item: dict, now_ms: int) -> bool:
    if item.get("cleared") is True:
        return False
    expires = parse_time_ms(item.get("expires") or item.get("end") or item.get("endTime"))
    if expires is not None and expires < now_ms:
        return False
    if item.get("active") is True or item.get("blocked") is True or item.get("cleared") is False:
        return True
    return False


def as_records(payload: Any, keys: tuple[str, ...]) -> tuple[list[dict], bool]:
    """Return records and whether the payload shape was not recognized."""
    if payload is None:
        return [], False
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)], False
    if isinstance(payload, dict):
        for key in keys:
            value = payload.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)], False
        if any(key in payload for key in ("pbid", "aiaScore", "title", "modelName")):
            return [payload], False
        if payload:
            return [], True
    return [], False


def _incident_device(record: dict) -> tuple[str, str | None]:
    devices = record.get("breachDevices") or record.get("devices") or []
    if isinstance(devices, dict):
        devices = [devices]
    if isinstance(devices, list):
        for device in devices:
            if not isinstance(device, dict):
                continue
            host = device.get("hostname") or device.get("identifier")
            ip = device.get("ip")
            if host or ip:
                raw = str(host) if host else None
                return device_label(raw, str(ip) if ip else None), raw
    return "Unknown device", None


def _breach_device(record: dict) -> tuple[str, str | None]:
    device = record.get("device") if isinstance(record.get("device"), dict) else None
    if device is None:
        for component in record.get("triggeredComponents") or []:
            if isinstance(component, dict) and isinstance(component.get("device"), dict):
                device = component["device"]
                break
    if isinstance(device, dict):
        host = device.get("hostname") or device.get("label")
        ip = device.get("ip")
        raw = str(host) if host else None
        return device_label(raw, str(ip) if ip else None), raw
    if record.get("hostname"):
        raw = str(record["hostname"])
        return device_label(raw, None), raw
    return "Unknown device", None


def _record_time(record: dict, *keys: str) -> int | None:
    for key in keys:
        parsed = parse_time_ms(record.get(key))
        if parsed:
            return parsed
    periods = record.get("periods")
    if isinstance(periods, list) and periods and isinstance(periods[0], dict):
        return parse_time_ms(periods[0].get("start"))
    return None


def _score_label(score: int | None) -> str:
    return "—" if score is None else str(score)


def rewrite_link(url: str | None, ui_base: str, fallback: str | None) -> str | None:
    base = (ui_base or "").strip().rstrip("/")
    if url:
        if not base:
            return url
        parts = urlsplit(url)
        base_parts = urlsplit(base if "://" in base else "https://" + base)
        path = parts.path or "/"
        return urlunsplit((base_parts.scheme, base_parts.netloc, path, parts.query, parts.fragment))
    return fallback


def _link_for(ui_base: str, url: str | None, fragment: str | None) -> str | None:
    base = (ui_base or "").strip().rstrip("/")
    fallback = f"{base}/#{fragment}" if base and fragment else None
    return rewrite_link(url if isinstance(url, str) and url else None, base, fallback)


def _sort_alerts(items: list[Alert], sort: str, direction: str) -> list[Alert]:
    desc = direction == "desc"

    def present_key(item: Alert):
        if sort == "device":
            return item.device.casefold()
        if sort == "time":
            return item.time_ms if item.time_ms is not None else -1
        return item.score if item.score is not None else -1

    if sort == "device":
        return sorted(items, key=present_key, reverse=desc)
    valued = [item for item in items if present_key(item) != -1]
    missing = [item for item in items if present_key(item) == -1]
    valued.sort(key=present_key, reverse=desc)
    return valued + missing


def _rank(counter: dict[str, int]) -> list[CountRow]:
    ordered = sorted(counter.items(), key=lambda item: (-item[1], item[0].casefold()))[:8]
    if not ordered:
        return []
    peak = ordered[0][1] or 1
    return [
        CountRow(name, count, max(8, round(100 * count / peak)))
        for name, count in ordered
    ]


def _add_band(bands: Bands, score: int | None) -> None:
    if score is None:
        return
    name = band_name(score)
    setattr(bands, name, getattr(bands, name) + 1)


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _first_number(payload: Any, keys: set[str], depth: int = 0) -> int | None:
    if depth > 5 or not isinstance(payload, dict):
        return None
    for key, value in payload.items():
        if _norm_key(str(key)) in keys and isinstance(value, (int, float)) and not isinstance(value, bool):
            return int(value)
    for value in payload.values():
        if isinstance(value, dict):
            found = _first_number(value, keys, depth + 1)
            if found is not None:
                return found
    return None


def _aggregated_threats(payload: Any) -> dict[str, int]:
    totals: dict[str, int] = {}

    def add(name: str, count: int) -> None:
        clean = name.strip()
        if not clean or len(clean) > 80 or clean.casefold() in {"held", "actioned", "released"}:
            return
        totals[clean] = max(totals.get(clean, 0), count)

    def walk(node: Any, depth: int) -> None:
        if depth > 6:
            return
        if isinstance(node, list):
            for item in node:
                walk(item, depth + 1)
            return
        if not isinstance(node, dict):
            return
        label = None
        for key in ("threat", "threatType", "category", "tag", "name"):
            value = node.get(key)
            if isinstance(value, str) and value.strip():
                label = value.strip()
                break
        count = None
        for key in ("count", "total", "messages"):
            value = node.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                count = int(value)
                break
        if label and count is not None:
            add(label, count)
            return
        for value in node.values():
            if isinstance(value, (list, dict)):
                walk(value, depth + 1)

    walk(payload, 0)
    return totals


def _individual_threats(payload: Any) -> dict[str, int]:
    totals: dict[str, int] = {}

    def walk(node: Any, depth: int) -> None:
        if depth > 6:
            return
        if isinstance(node, list):
            for item in node:
                walk(item, depth + 1)
            return
        if not isinstance(node, dict):
            return
        label = None
        for key in ("threat", "threatType", "category", "tag"):
            value = node.get(key)
            if isinstance(value, str) and value.strip():
                label = value.strip()
                break
        if label and label.casefold() not in {"held", "actioned", "released"} and len(label) <= 80:
            totals[label] = totals.get(label, 0) + 1
            return
        for value in node.values():
            if isinstance(value, (list, dict)):
                walk(value, depth + 1)

    walk(payload, 0)
    return totals


def parse_email(email: dict | None) -> EmailPanel:
    unavailable = "Email security data is not available. The rest of the dashboard is unaffected."
    if not email:
        return EmailPanel(False, unavailable, None, None, [])
    payloads = [
        email.get("action_summary"),
        email.get("dash_stats"),
        email.get("search"),
        email.get("user_anomaly"),
    ]
    if all(item is None for item in payloads):
        return EmailPanel(False, str(email.get("error") or unavailable), None, None, [])
    held = None
    actioned = None
    for payload in payloads:
        if held is None:
            held = _first_number(payload, _HELD_KEYS)
        if actioned is None:
            actioned = _first_number(payload, _ACTION_KEYS)
    threats: dict[str, int] = {}
    for payload in (email.get("dash_stats"), email.get("action_summary")):
        threats.update(_aggregated_threats(payload))
    if not threats:
        for payload in (email.get("search"), email.get("user_anomaly")):
            for name, count in _individual_threats(payload).items():
                threats[name] = threats.get(name, 0) + count
    rows = _rank(threats)[:6]
    if held is None and actioned is None and not rows:
        message = str(
            email.get("error")
            or "Darktrace returned email data, but it did not include held messages, actions, or threat types."
        )
        return EmailPanel(False, message, None, None, [])
    return EmailPanel(True, "", held, actioned, rows)


def _iter_dicts(payload: Any, depth: int = 0):
    if payload is None or depth > 6:
        return
    if isinstance(payload, list):
        for item in payload:
            yield from _iter_dicts(item, depth + 1)
    elif isinstance(payload, dict):
        yield payload
        for value in payload.values():
            if isinstance(value, (list, dict)):
                yield from _iter_dicts(value, depth + 1)


def _domain_rows(payload: Any) -> list[DomainRow]:
    rows: list[DomainRow] = []
    seen: set[str] = set()
    for item in _iter_dicts(payload):
        if item.get("sender") or item.get("source"):
            continue
        name = item.get("domain") or item.get("domainName")
        if not isinstance(name, str) or "." not in name:
            continue
        key = name.casefold()
        if key in seen:
            continue
        seen.add(key)
        policy = item.get("policy") or item.get("dmarcPolicy") or item.get("disposition") or item.get("p")
        compliance = item.get("compliance")
        if compliance is None:
            compliance = item.get("alignedPct") or item.get("passRate") or item.get("compliancePercent")
        if isinstance(compliance, (int, float)) and not isinstance(compliance, bool):
            number = float(compliance)
            if number <= 1:
                number *= 100
            compliance_label = f"{half_up(number)}%"
        elif compliance is None:
            compliance_label = "Not reported"
        else:
            compliance_label = str(compliance)
        rows.append(DomainRow(name, str(policy or "Not reported"), compliance_label))
    return rows[:12]


def _new_senders(payload: Any) -> list[SenderRow]:
    rows: list[SenderRow] = []
    seen: set[str] = set()
    for item in _iter_dicts(payload):
        name = item.get("sender") or item.get("source") or item.get("sourceName")
        if not isinstance(name, str) or not name.strip():
            continue
        is_new = (
            item.get("new") is True
            or item.get("isNew") is True
            or str(item.get("status") or "").lower() == "new"
        )
        if not is_new:
            continue
        key = name.casefold()
        if key in seen:
            continue
        seen.add(key)
        messages = item.get("messages") or item.get("count")
        detail = "New sender"
        if isinstance(messages, (int, float)) and not isinstance(messages, bool):
            detail = f"New sender · {int(messages)} messages"
        rows.append(SenderRow(name.strip(), detail))
    return rows[:8]


def parse_dmarc(dmarc: dict | None) -> DmarcPanel:
    if not dmarc or not dmarc.get("product_found"):
        return DmarcPanel(
            False,
            "No DMARC product is listed for this Darktrace client application. "
            "If the city uses Darktrace DMARC, add that product with a basic (read) scope.",
            [],
            [],
        )
    domains_payload = dmarc.get("domains")
    sources_payload = dmarc.get("sources")
    if dmarc.get("error") and domains_payload is None and sources_payload is None:
        return DmarcPanel(
            False,
            "DMARC is listed, but domain and sender data were not available. " + str(dmarc["error"]),
            [],
            [],
        )
    domains = _domain_rows(domains_payload)
    senders = _new_senders(sources_payload) or _new_senders(domains_payload)
    if not domains and not senders:
        return DmarcPanel(
            False,
            "DMARC responded, but no domain compliance or new senders were found.",
            [],
            [],
        )
    return DmarcPanel(True, "", domains, senders)


def _probe_rows(probes: Any, times: list[int]) -> list[SensorRow]:
    rows: list[SensorRow] = []
    if isinstance(probes, dict):
        items = list(probes.values())
    elif isinstance(probes, list):
        items = probes
    else:
        return rows
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("hostname") or item.get("label") or item.get("name") or "Sensor")
        kind = str(item.get("type") or item.get("kind") or "Sensor")
        parsed = parse_time_ms(item.get("lastSeen") or item.get("time") or item.get("mostRecentTraffic"))
        if parsed:
            times.append(parsed)
        iface = str(item.get("networkInterfacesState_eth0") or item.get("status") or "").lower()
        if iface in {"up", "ok", "healthy", "online", "connected"}:
            state = "Up"
        elif iface in {"down", "offline", "error", "failed"}:
            state = "Down"
        elif iface:
            state = iface
        else:
            state = "Reported"
        load = item.get("load")
        if isinstance(load, (int, float)) and not isinstance(load, bool):
            state = f"{state} · load {int(load)}%"
        rows.append(SensorRow(name, kind, state, format_pacific(parsed) if parsed else "Not reported"))
    return rows


def parse_health(health: dict | None) -> HealthPanel:
    missing = "Appliance and sensor health is not available. The rest of the dashboard is unaffected."
    if not health:
        return HealthPanel(False, missing, "", "", "", "", [])
    status = health.get("status") if isinstance(health.get("status"), dict) else {}
    csensor = health.get("csensor_stats") if isinstance(health.get("csensor_stats"), dict) else {}
    sensor = health.get("sensor_status") if isinstance(health.get("sensor_status"), dict) else {}
    if not status and not csensor and not sensor:
        return HealthPanel(False, str(health.get("error") or missing), "", "", "", "", [])
    times: list[int] = []
    for value in (status.get("time"), sensor.get("time")):
        parsed = parse_time_ms(value)
        if parsed:
            times.append(parsed)
    sensors: list[SensorRow] = []
    sensors.extend(_probe_rows(status.get("probes") or status.get("sensors"), times))
    sensors.extend(_probe_rows(sensor.get("sensors") or sensor.get("probes"), times))
    bandwidth = csensor.get("bandwidth")
    if isinstance(bandwidth, list) and bandwidth and isinstance(bandwidth[-1], dict):
        last = bandwidth[-1]
        parsed = parse_time_ms(last.get("timems") or last.get("time"))
        if parsed:
            times.append(parsed)
        kb = last.get("kb")
        if isinstance(kb, (int, float)) and not isinstance(kb, bool):
            sensors.append(
                SensorRow(
                    "cSensor traffic",
                    "cSensor",
                    f"Last interval {int(kb):,} KB",
                    format_pacific(parsed) if parsed else "Not reported",
                )
            )
    last_ms = max(times) if times else None
    if status.get("excessTraffic") is True or sensor.get("excessTraffic") is True:
        traffic = "High — the appliance is receiving more traffic than it can process"
    else:
        traffic = "Normal"
    version = str(status.get("version") or sensor.get("version") or "Not reported")
    hostname = str(status.get("hostname") or sensor.get("hostname") or "Master")
    return HealthPanel(
        True,
        "",
        version,
        hostname,
        format_pacific(last_ms) if last_ms else "Not reported",
        traffic,
        sensors[:12],
    )


def list_products(payload: Any) -> list[dict]:
    if isinstance(payload, dict):
        items = payload.get("products")
        if isinstance(items, list):
            return [item for item in items if isinstance(item, dict)]
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    return []


def product_request_id(product: dict) -> str:
    """Prefer the instance id, then the product UUID, then the name."""
    for key in ("accessId", "instanceId", "productId", "name"):
        value = product.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def classify_product(product: dict) -> str:
    blob = " ".join(
        str(product.get(key) or "")
        for key in ("accessId", "name", "product", "type", "productType", "license")
    ).lower()
    if "dmarc" in blob:
        return "dmarc"
    if "csensor" in blob or "c-sensor" in blob or "endpoint" in blob:
        return "csensor"
    if "agemail" in blob or re.search(r"\bemail\b", blob):
        return "email"
    if "visualiser" in blob or "visualizer" in blob or "threat-visual" in blob:
        return "network"
    return "other"


def validate_product_id(value: str) -> str:
    if not value or not _PRODUCT_ID.match(value):
        raise ValueError("The Darktrace product id is not valid")
    return value


def choose_products(products: list[dict], settings: Any) -> ChosenProducts:
    wanted = (settings.darktrace_access_id or "").strip()
    network = None
    for product in products:
        if product.get("accessId") == wanted or product_request_id(product) == wanted:
            network = product_request_id(product) or wanted
            break
    if network is None:
        for product in products:
            if classify_product(product) == "network":
                network = product_request_id(product)
                break
    if not network:
        network = wanted

    def first(kind: str, override: str) -> str | None:
        if override and override.strip():
            return override.strip()
        for product in products:
            if classify_product(product) == kind:
                ident = product_request_id(product)
                if ident:
                    return ident
        return None

    return ChosenProducts(
        network_id=network,
        email_id=first("email", getattr(settings, "darktrace_email_access_id", "")),
        dmarc_id=first("dmarc", getattr(settings, "darktrace_dmarc_access_id", "")),
        csensor_id=first("csensor", getattr(settings, "darktrace_csensor_access_id", "")),
    )


def _iter_actions(payload: Any) -> list[dict]:
    found: list[dict] = []

    def walk(node: Any, depth: int) -> None:
        if depth > 5:
            return
        if isinstance(node, list):
            for item in node:
                walk(item, depth + 1)
            return
        if not isinstance(node, dict):
            return
        if "action" in node or "codeid" in node or (
            isinstance(node.get("label"), str) and _RESPONSE.search(node["label"])
        ):
            found.append(node)
            return
        for value in node.values():
            if isinstance(value, (list, dict)):
                walk(value, depth + 1)

    walk(payload, 0)
    return found


def _make_alert(
    *,
    kind: str,
    title: str,
    score: int | None,
    time_ms: int | None,
    device: str,
    reasons: list[str],
    link: str | None,
    acknowledged: bool,
) -> Alert:
    return Alert(
        kind=kind,
        title=title or "Untitled alert",
        score=score,
        score_label=_score_label(score),
        time_ms=time_ms,
        time_label=format_pacific(time_ms),
        device=device,
        reasons=reasons,
        link=link,
        acknowledged=acknowledged,
        band=band_name(score) if score is not None else "low",
    )


def build_dashboard(
    raw: dict,
    now_ms: int,
    ui_base: str,
    sort: str = "score",
    direction: str = "desc",
    demo: bool = False,
) -> Dashboard:
    if sort not in {"score", "time", "device"}:
        sort = "score"
    if direction not in {"asc", "desc"}:
        direction = "desc"

    notices = [str(item) for item in raw.get("notices") or []]
    if raw.get("fatal"):
        notices.append(str(raw["fatal"]))
    for key, label in (
        ("incidents_error", "AI Analyst incidents"),
        ("breaches_error", "Model breaches"),
        ("antigena_error", "RESPOND actions"),
    ):
        if raw.get(key):
            notices.append(f"{label}: {raw[key]}")

    incident_records, incident_odd = as_records(
        raw.get("incidents"), ("incidentevents", "events", "incidents", "items")
    )
    breach_records, breach_odd = as_records(
        raw.get("breaches"), ("modelbreaches", "breaches", "items")
    )
    if incident_odd:
        notices.append("AI Analyst data came back in an unexpected shape.")
    if breach_odd:
        notices.append("Model breach data came back in an unexpected shape.")

    week_incidents: list[Alert] = []
    week_breaches: list[Alert] = []
    day_breaches: list[Alert] = []
    critical: list[Alert] = []
    devices: dict[str, int] = {}
    accounts: dict[str, int] = {}
    bands_24h = Bands()
    bands_7d = Bands()
    critical_pbids: set[str] = set()

    for record in incident_records:
        when = _record_time(record, "createdAt", "time", "timestamp")
        if not in_window(when, now_ms, WEEK_MS):
            continue
        device, raw_host = _incident_device(record)
        title = str(record.get("title") or "AI Analyst incident")
        names = [title, str(record.get("summariser") or ""), str(record.get("summary") or "")]
        names.extend(related_model_names(record))
        texts = names + [raw_host or "", device]
        score = analyst_score(record)
        reasons: list[str] = []
        if score is not None and score >= 80:
            reasons.append(REASON_SCORE)
        if is_account_hijack(texts):
            reasons.append(REASON_HIJACK)
        if is_ot([raw_host, device], names):
            reasons.append(REASON_OT)
        link = _link_for(
            ui_base,
            record.get("incidentEventUrl") if isinstance(record.get("incidentEventUrl"), str) else None,
            f"aiaincidentevent/{record['id']}" if record.get("id") else None,
        )
        alert = _make_alert(
            kind="AI Analyst",
            title=title,
            score=score,
            time_ms=when,
            device=device,
            reasons=reasons,
            link=link,
            acknowledged=record.get("acknowledged") is True,
        )
        week_incidents.append(alert)
        devices[device] = devices.get(device, 0) + 1
        for email in emails_in(raw_host, device, title):
            accounts[email] = accounts.get(email, 0) + 1
        if reasons and not alert.acknowledged and in_window(when, now_ms, DAY_MS):
            critical.append(alert)

    for record in breach_records:
        when = _record_time(record, "time", "creationTime", "timestamp")
        if not in_window(when, now_ms, WEEK_MS):
            continue
        device, raw_host = _breach_device(record)
        name = model_name(record) or "Model breach"
        texts = [name, raw_host or "", device, str(record.get("comment") or "")]
        score = model_score(record.get("score"))
        reasons = []
        if is_account_hijack(texts):
            reasons.append(REASON_HIJACK)
        if is_ot([raw_host, device], [name]):
            reasons.append(REASON_OT)
        if has_response_action(record):
            reasons.append(REASON_RESPONSE)
        pbid = str(record["pbid"]) if record.get("pbid") is not None else None
        link = _link_for(
            ui_base,
            record.get("breachUrl") if isinstance(record.get("breachUrl"), str) else None,
            f"modelbreach/{pbid}" if pbid else None,
        )
        alert = _make_alert(
            kind="Model breach",
            title=name,
            score=score,
            time_ms=when,
            device=device,
            reasons=reasons,
            link=link,
            acknowledged=record.get("acknowledged") is True,
        )
        week_breaches.append(alert)
        _add_band(bands_7d, score)
        devices[device] = devices.get(device, 0) + 1
        for email in emails_in(raw_host, device, name):
            accounts[email] = accounts.get(email, 0) + 1
        if in_window(when, now_ms, DAY_MS):
            day_breaches.append(alert)
            _add_band(bands_24h, score)
            if reasons and not alert.acknowledged:
                critical.append(alert)
                if pbid:
                    critical_pbids.add(pbid)

    for record in _iter_actions(raw.get("antigena")):
        when = _record_time(record, "start", "timems", "time", "createdAt")
        recent = in_window(when, now_ms, DAY_MS)
        active = action_is_active(record, now_ms)
        if not recent and not active:
            continue
        pbid = str(record["pbid"]) if record.get("pbid") is not None else None
        if pbid and pbid in critical_pbids:
            continue
        host = record.get("hostname") or record.get("device")
        raw_host = None
        if isinstance(host, dict):
            raw_host = str(host.get("hostname") or "") or None
            ip = host.get("ip")
            device = device_label(raw_host, str(ip) if ip else None)
        elif isinstance(host, str):
            raw_host = host
            device = device_label(host, str(record.get("ip") or "") or None)
        else:
            device = device_label(None, str(record.get("ip") or "") or None)
        label = str(record.get("label") or record.get("action") or model_name(record) or "RESPOND action")
        link = _link_for(ui_base, None, f"modelbreach/{pbid}" if pbid else None)
        alert = _make_alert(
            kind="RESPOND",
            title=label,
            score=model_score(record.get("score")) if record.get("score") is not None else None,
            time_ms=when,
            device=device,
            reasons=[REASON_RESPONSE],
            link=link,
            acknowledged=False,
        )
        if recent or active:
            critical.append(alert)

    critical = _sort_alerts(critical, "score", "desc")
    if len(critical) > 40:
        notices.append(f"Showing 40 of {len(critical)} critical items.")
        critical = critical[:40]

    incident_total = len(week_incidents)
    incidents = _sort_alerts(week_incidents, sort, direction)
    if len(incidents) > 100:
        notices.append(f"Showing 100 of {incident_total} AI Analyst incidents.")
        incidents = incidents[:100]

    def breach_rows(items: list[Alert]) -> list[Alert]:
        return _sort_alerts(items, "score", "desc")[:12]

    if raw.get("incidents_error"):
        incident_message = str(raw["incidents_error"])
    elif not incidents:
        incident_message = "No AI Analyst incidents in the last 7 days."
    else:
        incident_message = ""
    if raw.get("breaches_error"):
        breach_message = str(raw["breaches_error"])
    elif not week_breaches:
        breach_message = "No model breaches in the last 7 days."
    else:
        breach_message = ""

    return Dashboard(
        demo=demo,
        generated_label=format_pacific(now_ms),
        notices=notices,
        critical=critical,
        incidents=incidents,
        incident_total=incident_total,
        incident_message=incident_message,
        bands_24h=bands_24h,
        bands_7d=bands_7d,
        breach_message=breach_message,
        breaches_24h=breach_rows(day_breaches),
        breaches_7d=breach_rows(week_breaches),
        top_devices=_rank(devices),
        top_accounts=_rank(accounts),
        email=parse_email(raw.get("email")),
        dmarc=parse_dmarc(raw.get("dmarc")),
        health=parse_health(raw.get("health")),
    )
