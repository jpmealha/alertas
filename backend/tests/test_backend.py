from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Dict

import httpx
from fastapi.testclient import TestClient

from app.collectors import classify_dshield_event, classify_otx_tags, parse_dshield_payload
from app.config import Settings
from app.db import AlertDatabase
from app.geoip import GeoIPResolver
from app.main import create_app
from app.models import GeoLocation
from app.sync import run_sync_cycle


def _test_settings(tmp_path: Path) -> Settings:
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


def test_sync_cycle_with_mocked_upstream_and_geoip(tmp_path: Path):
    settings = _test_settings(tmp_path)
    db = AlertDatabase(settings.db_path)
    resolver = GeoIPResolver(db=db)

    def handler(request: httpx.Request) -> httpx.Response:
        if "isc.sans.edu" in str(request.url):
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
        if "ip-api.com/batch" in str(request.url):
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
        return httpx.Response(404)

    async def _run():
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            return await run_sync_cycle(db=db, resolver=resolver, settings=settings, client=client)

    result = asyncio.run(_run())

    assert result.stored_alerts == 2
    assert result.errors == []
    assert db.count_geoip_cache() == 2

    all_alerts = db.list_alerts()
    assert len(all_alerts) == 2

    port_scans = db.list_alerts(category="port_scan")
    assert len(port_scans) == 1
    assert port_scans[0].geo.city == "Frankfurt"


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
        assert body["total_alerts"] == 10

        alerts_resp = client.get("/api/alerts?category=port_scan")
        assert alerts_resp.status_code == 200
        alerts_data = alerts_resp.json()
        assert alerts_data["total"] >= 1
        assert all(a["category"] == "port_scan" for a in alerts_data["alerts"])

        alias_resp = client.get("/api/alertas?limit=3")
        assert alias_resp.status_code == 200
        assert len(alias_resp.json()["alerts"]) == 3

        geojson_resp = client.get("/api/alerts.geojson?limit=5")
        assert geojson_resp.status_code == 200
        gj = geojson_resp.json()
        assert gj["type"] == "FeatureCollection"
        assert len(gj["features"]) == 5
        assert gj["features"][0]["geometry"]["type"] == "Point"

        dashboard = client.get("/")
        assert dashboard.status_code == 200
        assert "maplibre-gl" in dashboard.text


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
    assert alerts_data["total"] == 10
    assert len(alerts_data["alerts"]) == 10

    geojson_data = json.loads((out_dir / "api" / "alerts.geojson").read_text(encoding="utf-8"))
    assert geojson_data["type"] == "FeatureCollection"
    assert len(geojson_data["features"]) == 10
