from __future__ import annotations

import asyncio
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict

import httpx
from fastapi.testclient import TestClient

from app.collectors import (
    classify_dshield_event,
    classify_otx_tags,
    parse_dshield_payload,
    parse_gdacs_geojson,
)
from app.config import Settings
from app.db import AlertDatabase
from app.geoip import GeoIPResolver
from app.main import create_app
from app.models import GeoLocation
from app.sync import run_sync_cycle


def _test_settings(
    tmp_path: Path,
    enable_gdacs: bool = True,
) -> Settings:
    return Settings(
        host="127.0.0.1",
        port=8000,
        db_path=tmp_path / "test_alertas.db",
        sync_interval_seconds=900,
        retention_hours=48,
        enable_dshield=True,
        dshield_limit=10,
        abuseipdb_api_key=None,
        otx_api_key=None,
        geoip_mmdb_path=None,
        seed_demo_on_empty=True,
        enable_gdacs=enable_gdacs,
        gdacs_lookback_days=7,
    )


def test_parse_dshield_payload_variants():
    payload_nested = {
        "topips": {
            "ipaddress": [
                {"source": "45.33.32.156", "reports": "12000", "targets": "250"},
                {"source": "192.168.1.5", "reports": "999", "targets": "10"},  # privado, filtrado
            ]
        }
    }
    events = parse_dshield_payload(payload_nested)
    assert len(events) == 1
    assert events[0].ip == "45.33.32.156"
    assert events[0].category == "port_scan"
    assert events[0].severity == "high"

    payload_dict_indexed = {
        "0": {"source": "93.184.216.34", "reports": "25000", "targets": "12"},
    }
    events2 = parse_dshield_payload(payload_dict_indexed)
    assert len(events2) == 1
    assert events2[0].category == "ddos"
    assert events2[0].severity == "critical"


def test_classifications():
    cat, sev, conf = classify_dshield_event(reports=3000, targets=30)
    assert cat == "brute_force"
    assert sev == "medium"
    assert conf >= 70

    assert classify_otx_tags(["mirai", "scanner"], "IoT scan") == "port_scan"
    assert classify_otx_tags(["ransomware"], "C2 infra") == "malware"
    assert classify_otx_tags(["sqli", "cve-2026"], "Web exploit") == "web_attack"


def test_parse_gdacs_geojson():
    now = datetime(2026, 12, 23, 18, 0, 0, tzinfo=timezone.utc)
    payload = {
        "type": "FeatureCollection",
        "features": [
            {
                "type": "Feature",
                "geometry": {"type": "Point", "coordinates": [-51.2177, -30.0346]},
                "properties": {
                    "eventid": 1102983,
                    "eventtype": "FL",
                    "alertlevel": "Red",
                    "country": "Brazil",
                    "iso3": "BRA",
                    "name": "Flood in Brazil",
                    "description": "Severe river flooding",
                    "fromdate": "2026-12-20T00:00:00",
                    "todate": "2026-12-23T00:00:00",
                    "datemodified": "2026-12-23T14:30:00",
                },
            },
            {
                "type": "Feature",
                "geometry": {"type": "Point", "coordinates": [121.0, 14.6]},
                "properties": {
                    "eventid": 1009912,
                    "eventtype": "TC",
                    "alertlevel": "Orange",
                    "country": "Philippines",
                    "iso3": "PHL",
                    "name": "Tropical Cyclone Test",
                    "fromdate": "Wed, 23 Dec 2026 06:00:00 GMT",
                    "todate": "Thu, 24 Dec 2026 12:00:00 GMT",
                },
            },
            # Sismo (EQ) -> ignorado pelo colector meteorológico
            {
                "type": "Feature",
                "geometry": {"type": "Point", "coordinates": [139.7, 35.6]},
                "properties": {
                    "eventid": 999999,
                    "eventtype": "EQ",
                    "alertlevel": "Red",
                    "country": "Japan",
                },
            },
        ],
    }

    alerts = parse_gdacs_geojson(payload, now=now)
    assert len(alerts) == 2
    by_id = {a.id: a for a in alerts}
    assert by_id["gdacs:FL:1102983"].category == "flood"
    assert by_id["gdacs:FL:1102983"].severity == "critical"
    assert by_id["gdacs:FL:1102983"].domain == "weather"
    assert by_id["gdacs:TC:1009912"].category == "storm"
    assert by_id["gdacs:TC:1009912"].severity == "high"


def test_sync_cycle_combines_cyber_and_weather_sources(tmp_path: Path):
    settings = _test_settings(tmp_path, enable_gdacs=True)
    db = AlertDatabase(settings.db_path)
    resolver = GeoIPResolver(db=db)
    future_iso = (datetime.now(timezone.utc) + timedelta(hours=12)).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%S")
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%S")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "isc.sans.edu" in url:
            return httpx.Response(
                200,
                json={
                    "topips": {
                        "ipaddress": [
                            {"source": "45.33.32.156", "reports": "15400", "targets": "320"},
                            {"source": "93.184.216.34", "reports": "2200", "targets": "15"},
                        ]
                    }
                },
            )
        if "ip-api.com/batch" in url:
            return httpx.Response(
                200,
                json=[
                    {
                        "status": "success",
                        "query": "45.33.32.156",
                        "country": "Germany",
                        "countryCode": "DE",
                        "city": "Frankfurt",
                        "lat": 50.1109,
                        "lon": 8.6821,
                        "as": "AS24940 Hetzner",
                        "org": "Hetzner Online GmbH",
                    },
                    {
                        "status": "success",
                        "query": "93.184.216.34",
                        "country": "Portugal",
                        "countryCode": "PT",
                        "city": "Lisboa",
                        "lat": 38.7223,
                        "lon": -9.1393,
                        "as": "AS3243 MEO",
                        "org": "MEO",
                    },
                ],
            )
        if "gdacs.org" in url:
            return httpx.Response(
                200,
                json={
                    "type": "FeatureCollection",
                    "features": [
                        {
                            "type": "Feature",
                            "geometry": {"type": "Point", "coordinates": [-46.63, -23.55]},
                            "properties": {
                                "eventid": 777,
                                "eventtype": "FL",
                                "alertlevel": "Red",
                                "country": "Brazil",
                                "iso3": "BRA",
                                "name": "Flood SP",
                                "datemodified": now_iso,
                                "todate": future_iso,
                            },
                        }
                    ],
                },
            )
        return httpx.Response(404)

    async def _run():
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            return await run_sync_cycle(db=db, resolver=resolver, settings=settings, client=client)

    result = asyncio.run(_run())

    assert result.stored_alerts == 3
    assert result.errors == []
    assert set(result.sources_used) == {"dshield", "gdacs"}
    # Apenas os 2 IPs de cibersegurança foram resolvidos por GeoIP
    assert db.count_geoip_cache() == 2

    all_alerts = db.list_alerts()
    assert len(all_alerts) == 3

    cyber_alerts = db.list_alerts(domain="cyber")
    weather_alerts = db.list_alerts(domain="weather")
    assert len(cyber_alerts) == 2
    assert len(weather_alerts) == 1

    port_scans = db.list_alerts(category="port_scan")
    assert len(port_scans) == 1
    assert port_scans[0].geo.city == "Frankfurt"


def test_sqlite_migrates_legacy_alerts_table(tmp_path: Path):
    db_path = tmp_path / "legacy.db"
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            """
            CREATE TABLE alerts (
                id TEXT PRIMARY KEY,
                ip TEXT NOT NULL,
                source TEXT NOT NULL,
                category TEXT NOT NULL,
                category_label TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence INTEGER NOT NULL,
                reports INTEGER NOT NULL,
                targets INTEGER NOT NULL,
                observed_at TEXT NOT NULL,
                description TEXT NOT NULL,
                lat REAL NOT NULL,
                lon REAL NOT NULL,
                country_code TEXT,
                country TEXT,
                city TEXT,
                asn TEXT,
                org TEXT,
                synced_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            INSERT INTO alerts VALUES (
                'dshield:1.2.3.4', '1.2.3.4', 'dshield', 'port_scan', 'Port Scan',
                'high', 85, 100, 10, '2026-12-23T12:00:00Z', 'legacy',
                38.7, -9.1, 'PT', 'Portugal', 'Lisboa', 'AS1', 'ISP', '2026-12-23T12:00:00Z'
            )
            """
        )

    db = AlertDatabase(db_path)
    alerts = db.list_alerts(domain="cyber")
    assert len(alerts) == 1
    assert alerts[0].domain == "cyber"
    assert alerts[0].ip == "1.2.3.4"


def test_fastapi_endpoints_and_geojson(tmp_path: Path):
    settings = _test_settings(tmp_path)
    app = create_app(settings=settings, enable_background_sync=False)

    # Semear dados na cache diretamente via db para testar os endpoints HTTP
    db: AlertDatabase = app.state.db
    from app.collectors import build_demo_alerts

    db.upsert_alerts(build_demo_alerts())
    db.put_geoip_batch(
        {"198.51.100.14": GeoLocation(lat=50.11, lon=8.68, country_code="DE", country="Germany")}
    )

    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        body: Dict = health.json()
        assert body["status"] == "ok"
        assert body["total_alerts"] == 12
        assert "ipma" not in body["sources_enabled"]
        assert "gdacs" in body["sources_enabled"]

        cyber_resp = client.get("/api/alerts?domain=cyber")
        assert cyber_resp.status_code == 200
        cyber_data = cyber_resp.json()
        assert cyber_data["total"] == 10
        assert all(a["domain"] == "cyber" for a in cyber_data["alerts"])

        weather_resp = client.get("/api/alerts?domain=weather")
        assert weather_resp.status_code == 200
        weather_data = weather_resp.json()
        assert weather_data["total"] == 2
        assert all(a["domain"] == "weather" for a in weather_data["alerts"])

        alerts_resp = client.get("/api/alerts?category=port_scan")
        assert alerts_resp.status_code == 200
        alerts_data = alerts_resp.json()
        assert alerts_data["total"] >= 1
        assert all(a["category"] == "port_scan" for a in alerts_data["alerts"])

        alias_resp = client.get("/api/alertas?limit=3")
        assert alias_resp.status_code == 200
        assert len(alias_resp.json()["alerts"]) == 3

        geojson_resp = client.get("/api/alerts.geojson?domain=weather&limit=5")
        assert geojson_resp.status_code == 200
        gj = geojson_resp.json()
        assert gj["type"] == "FeatureCollection"
        assert len(gj["features"]) == 2
        assert gj["features"][0]["geometry"]["type"] == "Point"
        assert gj["features"][0]["properties"]["domain"] == "weather"

        dashboard = client.get("/")
        assert dashboard.status_code == 200
        assert "maplibre-gl" in dashboard.text
        assert "Meteorologia" in dashboard.text


def test_export_static_site_for_github_pages(tmp_path: Path):
    import json
    from app.collectors import build_demo_alerts
    from app.export_static import export_static_site

    settings = _test_settings(tmp_path)
    db = AlertDatabase(settings.db_path)
    db.upsert_alerts(build_demo_alerts())

    out_dir = tmp_path / "dist-pages"
    export_static_site(db=db, settings=settings, out_dir=out_dir)

    assert (out_dir / ".nojekyll").exists()
    assert (out_dir / "index.html").exists()
    assert (out_dir / "api" / "alerts.json").exists()
    assert (out_dir / "api" / "alertas.json").exists()
    assert (out_dir / "api" / "health.json").exists()
    assert (out_dir / "api" / "alerts.geojson").exists()

    alerts_data = json.loads((out_dir / "api" / "alerts.json").read_text(encoding="utf-8"))
    assert alerts_data["total"] == 12
    assert len(alerts_data["alerts"]) == 12
    assert "weather" in alerts_data["domains"]

    geojson_data = json.loads((out_dir / "api" / "alerts.geojson").read_text(encoding="utf-8"))
    assert geojson_data["type"] == "FeatureCollection"
    assert len(geojson_data["features"]) == 12
