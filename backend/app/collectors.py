from __future__ import annotations

import email.utils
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


def _parse_datetime(raw: Optional[str]) -> Optional[datetime]:
    if not raw:
        return None
    text = str(raw).strip()
    if not text:
        return None
    iso_text = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(iso_text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def normalize_timestamp(raw: Optional[str]) -> str:
    dt = _parse_datetime(raw)
    if dt is None:
        return _format_iso(_utc_now())
    return _format_iso(dt)


def _extract_geojson_point(feature: Dict[str, Any]) -> Optional[Tuple[float, float]]:
    geom = feature.get("geometry")
    if isinstance(geom, dict):
        gtype = geom.get("type")
        coords = geom.get("coordinates")
        if gtype == "Point" and isinstance(coords, list) and len(coords) >= 2:
            return float(coords[1]), float(coords[0])
        if gtype == "Polygon" and isinstance(coords, list) and coords and isinstance(coords[0], list):
            ring = coords[0]
            if ring:
                lons = [float(p[0]) for p in ring if isinstance(p, list) and len(p) >= 2]
                lats = [float(p[1]) for p in ring if isinstance(p, list) and len(p) >= 2]
                if lons and lats:
                    return sum(lats) / len(lats), sum(lons) / len(lons)
    bbox = feature.get("bbox")
    if isinstance(bbox, list) and len(bbox) >= 4:
        return (float(bbox[1]) + float(bbox[3])) / 2.0, (float(bbox[0]) + float(bbox[2])) / 2.0
    return None


def parse_gdacs_geojson(payload: Any, now: Optional[datetime] = None) -> List[ThreatAlert]:
    """Interpreta eventos globais de cheias (FL) e ciclones/tempestades (TC) do GDACS."""
    if not isinstance(payload, dict):
        return []
    features = payload.get("features")
    if not isinstance(features, list):
        return []

    ref_now = now or _utc_now()
    alerts: List[ThreatAlert] = []
    seen_ids = set()

    for feat in features:
        if not isinstance(feat, dict):
            continue
        props = feat.get("properties")
        if not isinstance(props, dict):
            continue

        event_type = str(props.get("eventtype") or "").strip().upper()
        if event_type not in ("FL", "TC"):
            continue

        event_id = str(props.get("eventid") or "").strip()
        if not event_id or event_id in seen_ids:
            continue

        coords = _extract_geojson_point(feat)
        if coords is None:
            continue
        lat, lon = coords

        seen_ids.add(event_id)
        category = "flood" if event_type == "FL" else "storm"
        type_pt = "Cheias" if event_type == "FL" else "Ciclone / Tempestade"

        raw_level = str(props.get("alertlevel") or "Green").strip().lower()
        if raw_level == "red":
            severity, confidence, level_pt = "critical", 95, "Vermelho"
        elif raw_level == "orange":
            severity, confidence, level_pt = "high", 85, "Laranja"
        else:
            severity, confidence, level_pt = "low", 68, "Verde"

        country = str(props.get("country") or "").strip() or None
        iso3 = str(props.get("iso3") or "").strip().upper() or None
        name = str(props.get("name") or props.get("eventname") or "").strip()
        raw_desc = str(props.get("description") or props.get("htmldescription") or "").strip()

        title = f"{type_pt} ({level_pt}) — {country}" if country else (name or f"{type_pt} ({level_pt})")

        modified_dt = _parse_datetime(props.get("datemodified"))
        from_dt = _parse_datetime(props.get("fromdate"))
        to_dt = _parse_datetime(props.get("todate"))
        observed_dt = modified_dt or from_dt or ref_now
        # Se o evento terminou hoje/recentemente, garante validade até ao fim do dia para visibilidade
        valid_until_dt = to_dt
        if valid_until_dt is not None and valid_until_dt.date() >= ref_now.date():
            valid_until_dt = valid_until_dt.replace(hour=23, minute=59, second=59)

        description = raw_desc or f"Alerta {level_pt} GDACS: {name or type_pt}."

        alerts.append(
            ThreatAlert(
                id=f"gdacs:{event_type}:{event_id}",
                ip=f"GDACS:{event_type}-{event_id}",
                domain="weather",
                title=title,
                source="gdacs",
                category=category,
                category_label=CATEGORY_LABELS[category],
                severity=severity,
                confidence=confidence,
                reports=1,
                targets=1,
                observed_at=_format_iso(observed_dt),
                valid_until=_format_iso(valid_until_dt) if valid_until_dt is not None else None,
                description=description,
                geo=GeoLocation(
                    lat=round(lat, 4),
                    lon=round(lon, 4),
                    country_code=iso3[:2] if iso3 and len(iso3) == 2 else iso3,
                    country=country,
                    city=name if (name and name != country) else None,
                    org="GDACS (ONU / Comissão Europeia)",
                ),
            )
        )

    return alerts


async def fetch_gdacs_weather(client: httpx.AsyncClient, settings: Settings) -> List[ThreatAlert]:
    now = _utc_now()
    from_date = (now - timedelta(days=settings.gdacs_lookback_days)).strftime("%Y-%m-%d")
    to_date = now.strftime("%Y-%m-%d")
    url = "https://www.gdacs.org/gdacsapi/api/events/geteventlist/SEARCH"
    resp = await client.get(
        url,
        params={
            "eventlist": "FL;TC",
            "alertlevel": "green;orange;red",
            "fromdate": from_date,
            "todate": to_date,
        },
        headers={"User-Agent": settings.user_agent, "Accept": "application/json"},
        timeout=20.0,
    )
    resp.raise_for_status()
    return parse_gdacs_geojson(resp.json(), now=now)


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
                domain="cyber",
                title=ip,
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

    weather_samples = [
        (
            "demo:gdacs:FL:9001",
            "GDACS:FL-9001",
            "Cheias (Vermelho) — Brasil",
            "flood",
            "critical",
            95,
            25,
            24,
            -30.0346,
            -51.2177,
            "BR",
            "Brasil",
            "Rio Grande do Sul",
            "GDACS (ONU / Comissão Europeia)",
            "[Modo demonstração] Alerta Vermelho GDACS: cheias severas na bacia hidrográfica do sul do Brasil.",
        ),
        (
            "demo:gdacs:TC:9002",
            "GDACS:TC-9002",
            "Ciclone / Tempestade (Laranja) — Filipinas",
            "storm",
            "high",
            85,
            40,
            24,
            14.5995,
            120.9842,
            "PH",
            "Filipinas",
            "Luzon",
            "GDACS (ONU / Comissão Europeia)",
            "[Modo demonstração] Alerta Laranja GDACS: ciclone tropical com ventos fortes e precipitação intensa.",
        ),
    ]
    for wid, code, title, cat, sev, conf, mins_ago, valid_hrs, lat, lon, cc, country, city, org, desc in weather_samples:
        alerts.append(
            ThreatAlert(
                id=wid,
                ip=code,
                domain="weather",
                title=title,
                source="demo",
                category=cat,
                category_label=CATEGORY_LABELS[cat],
                severity=sev,
                confidence=conf,
                reports=1,
                targets=1,
                observed_at=_format_iso(now - timedelta(minutes=mins_ago)),
                valid_until=_format_iso(now + timedelta(hours=valid_hrs)),
                description=desc,
                geo=GeoLocation(
                    lat=lat,
                    lon=lon,
                    country_code=cc,
                    country=country,
                    city=city,
                    org=org,
                ),
            )
        )
    return alerts
