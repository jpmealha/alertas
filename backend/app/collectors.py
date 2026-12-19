from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.config import Settings
from app.models import CATEGORY_LABELS, GeoLocation, ThreatAlert

logger = logging.getLogger("alertas.collectors")


@dataclass
class RawThreatEvent:
    ip: str
    source: str
    category: str
    severity: str
    confidence: int
    reports: int
    targets: int
    observed_at: str
    description: str
    country_hint: Optional[str] = None


def is_public_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return bool(addr.is_global)
    except ValueError:
        return False


def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _format_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_timestamp(raw: Optional[str]) -> str:
    if not raw:
        return _format_iso(_utc_now())
    text = str(raw).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return _format_iso(dt)
    except ValueError:
        return _format_iso(_utc_now())


def classify_dshield_event(reports: int, targets: int) -> Tuple[str, str, int]:
    """Classifica eventos DShield com base no volume de registos e alvos distintos."""
    if targets >= 100:
        category = "port_scan"
    elif reports >= 5000 and targets < 25:
        category = "ddos"
    elif reports >= 1000 and targets < 100:
        category = "brute_force"
    else:
        category = "recon"

    if reports >= 20000 or targets >= 500:
        severity = "critical"
        confidence = 95
    elif reports >= 5000 or targets >= 150:
        severity = "high"
        confidence = 85
    elif reports >= 1000 or targets >= 40:
        severity = "medium"
        confidence = 72
    else:
        severity = "low"
        confidence = 60

    return category, severity, confidence


def classify_otx_tags(tags: List[str], pulse_name: str) -> str:
    joined = " ".join(tags + [pulse_name]).lower()
    if any(k in joined for k in ("ddos", "flood", "amplification", "botnet")):
        return "ddos"
    if any(k in joined for k in ("ssh", "brute", "rdp", "credential", "login")):
        return "brute_force"
    if any(k in joined for k in ("sql", "xss", "http", "web", "exploit", "cve", "rce")):
        return "web_attack"
    if any(k in joined for k in ("malware", "ransomware", "c2", "trojan", "cobalt")):
        return "malware"
    if any(k in joined for k in ("scan", "mirai", "telnet", "port")):
        return "port_scan"
    return "recon"


def parse_dshield_payload(payload: Any) -> List[RawThreatEvent]:
    """Suporta os vários formatos devolvidos pelo endpoint JSON da SANS ISC / DShield."""
    entries: List[Dict[str, Any]] = []
    if isinstance(payload, list):
        entries = [e for e in payload if isinstance(e, dict)]
    elif isinstance(payload, dict):
        if "topips" in payload:
            inner = payload["topips"]
            if isinstance(inner, dict) and "ipaddress" in inner:
                ip_nodes = inner["ipaddress"]
                if isinstance(ip_nodes, list):
                    entries = [e for e in ip_nodes if isinstance(e, dict)]
                elif isinstance(ip_nodes, dict):
                    entries = [ip_nodes]
            elif isinstance(inner, list):
                entries = [e for e in inner if isinstance(e, dict)]
        else:
            # Formato com chaves numéricas: {"0": {"source": ...}, "1": {...}}
            for key, val in payload.items():
                if key.isdigit() and isinstance(val, dict):
                    entries.append(val)

    now_iso = _format_iso(_utc_now())
    events: List[RawThreatEvent] = []
    for item in entries:
        ip = str(item.get("source") or item.get("ip") or "").strip()
        if not is_public_ip(ip):
            continue
        reports = int(item.get("reports") or item.get("count") or 0)
        targets = int(item.get("targets") or item.get("attacks") or 0)
        category, severity, confidence = classify_dshield_event(reports, targets)
        observed = normalize_timestamp(item.get("updated") or item.get("maxdate") or now_iso)
        events.append(
            RawThreatEvent(
                ip=ip,
                source="dshield",
                category=category,
                severity=severity,
                confidence=confidence,
                reports=max(1, reports),
                targets=max(0, targets),
                observed_at=observed,
                description=f"{reports} registos em {targets} alvos (SANS DShield)",
            )
        )
    return events


async def fetch_dshield(client: httpx.AsyncClient, settings: Settings) -> List[RawThreatEvent]:
    url = f"https://isc.sans.edu/api/topips/records/{settings.dshield_limit}?json"
    resp = await client.get(
        url,
        headers={"User-Agent": settings.user_agent, "Accept": "application/json"},
        timeout=15.0,
    )
    resp.raise_for_status()
    return parse_dshield_payload(resp.json())


async def fetch_abuseipdb(client: httpx.AsyncClient, settings: Settings) -> List[RawThreatEvent]:
    if not settings.abuseipdb_api_key:
        return []
    resp = await client.get(
        "https://api.abuseipdb.com/api/v2/blacklist",
        params={"confidenceMinimum": 80, "limit": 50},
        headers={
            "Key": settings.abuseipdb_api_key,
            "Accept": "application/json",
            "User-Agent": settings.user_agent,
        },
        timeout=15.0,
    )
    resp.raise_for_status()
    payload = resp.json()
    items = payload.get("data", []) if isinstance(payload, dict) else []
    events: List[RawThreatEvent] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        ip = str(item.get("ipAddress") or "").strip()
        if not is_public_ip(ip):
            continue
        confidence = int(item.get("abuseConfidenceScore") or 80)
        severity = "critical" if confidence >= 95 else "high" if confidence >= 85 else "medium"
        observed = normalize_timestamp(item.get("lastReportedAt"))
        events.append(
            RawThreatEvent(
                ip=ip,
                source="abuseipdb",
                category="brute_force" if confidence >= 90 else "port_scan",
                severity=severity,
                confidence=min(100, max(0, confidence)),
                reports=1,
                targets=0,
                observed_at=observed,
                description=f"Score de abuso {confidence}% na blacklist AbuseIPDB",
                country_hint=item.get("countryCode"),
            )
        )
    return events


async def fetch_otx(client: httpx.AsyncClient, settings: Settings) -> List[RawThreatEvent]:
    if not settings.otx_api_key:
        return []
    resp = await client.get(
        "https://otx.alienvault.com/api/v1/pulses/subscribed",
        params={"limit": 10},
        headers={
            "X-OTX-API-KEY": settings.otx_api_key,
            "Accept": "application/json",
            "User-Agent": settings.user_agent,
        },
        timeout=15.0,
    )
    resp.raise_for_status()
    payload = resp.json()
    pulses = payload.get("results", []) if isinstance(payload, dict) else []
    events: List[RawThreatEvent] = []
    seen_ips = set()
    for pulse in pulses:
        if not isinstance(pulse, dict):
            continue
        pulse_name = str(pulse.get("name") or "OTX Pulse")
        tags = [str(t) for t in (pulse.get("tags") or [])]
        category = classify_otx_tags(tags, pulse_name)
        pulse_time = normalize_timestamp(pulse.get("modified") or pulse.get("created"))
        for ind in pulse.get("indicators") or []:
            if not isinstance(ind, dict) or ind.get("type") != "IPv4":
                continue
            ip = str(ind.get("indicator") or "").strip()
            if ip in seen_ips or not is_public_ip(ip):
                continue
            seen_ips.add(ip)
            events.append(
                RawThreatEvent(
                    ip=ip,
                    source="otx",
                    category=category,
                    severity="high" if category in ("malware", "ddos", "web_attack") else "medium",
                    confidence=80,
                    reports=1,
                    targets=1,
                    observed_at=normalize_timestamp(ind.get("created") or pulse_time),
                    description=f"Indicador OTX: {pulse_name[:90]}",
                )
            )
            if len(events) >= 40:
                return events
    return events


def build_demo_alerts() -> List[ThreatAlert]:
    """Eventos de demonstração usados apenas quando o backend arranca offline e sem cache."""
    now = _utc_now()
    samples = [
        ("198.51.100.14", "port_scan", "critical", 94, 18420, 412, 6, 50.1109, 8.6821, "DE", "Germany", "Frankfurt", "AS24940", "Hetzner Online GmbH"),
        ("203.0.113.42", "brute_force", "high", 88, 6310, 48, 12, 37.7749, -122.4194, "US", "United States", "San Francisco", "AS14061", "DigitalOcean LLC"),
        ("198.51.100.77", "web_attack", "high", 84, 3190, 29, 19, 52.3676, 4.9041, "NL", "Netherlands", "Amsterdam", "AS16276", "OVH SAS"),
        ("203.0.113.88", "ddos", "critical", 96, 27900, 19, 25, 1.3521, 103.8198, "SG", "Singapore", "Singapore", "AS45102", "Alibaba Cloud"),
        ("192.0.2.55", "malware", "high", 86, 2450, 74, 34, -23.5505, -46.6333, "BR", "Brazil", "São Paulo", "AS28573", "Claro S.A."),
        ("198.51.100.109", "recon", "medium", 72, 1180, 95, 47, 48.8566, 2.3522, "FR", "France", "Paris", "AS12876", "Scaleway"),
        ("203.0.113.120", "port_scan", "medium", 75, 1890, 128, 61, 35.6762, 139.6503, "JP", "Japan", "Tokyo", "AS2516", "KDDI Corporation"),
        ("192.0.2.91", "brute_force", "high", 89, 5420, 31, 78, 51.5074, -0.1278, "GB", "United Kingdom", "London", "AS5089", "Virgin Media"),
        ("198.51.100.201", "web_attack", "medium", 74, 940, 22, 95, 40.4168, -3.7038, "ES", "Spain", "Madrid", "AS3352", "Telefonica de Espana"),
        ("203.0.113.215", "recon", "low", 62, 410, 17, 118, 38.7223, -9.1393, "PT", "Portugal", "Lisboa", "AS3243", "MEO Servicos"),
    ]
    alerts: List[ThreatAlert] = []
    for ip, cat, sev, conf, rep, tgt, mins_ago, lat, lon, cc, country, city, asn, org in samples:
        alerts.append(
            ThreatAlert(
                id=f"demo:{ip}",
                ip=ip,
                source="demo",
                category=cat,
                category_label=CATEGORY_LABELS[cat],
                severity=sev,
                confidence=conf,
                reports=rep,
                targets=tgt,
                observed_at=_format_iso(now - timedelta(minutes=mins_ago)),
                description=f"[Modo demonstração] {rep} registos em {tgt} alvos",
                geo=GeoLocation(
                    lat=lat,
                    lon=lon,
                    country_code=cc,
                    country=country,
                    city=city,
                    asn=asn,
                    org=org,
                ),
            )
        )
    return alerts
