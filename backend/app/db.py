from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional

from app.models import GeoLocation, ThreatAlert


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class AlertDatabase:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS geoip_cache (
                    ip TEXT PRIMARY KEY,
                    lat REAL NOT NULL,
                    lon REAL NOT NULL,
                    country_code TEXT,
                    country TEXT,
                    city TEXT,
                    asn TEXT,
                    org TEXT,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    ip TEXT NOT NULL,
                    domain TEXT NOT NULL DEFAULT 'cyber',
                    title TEXT,
                    source TEXT NOT NULL,
                    category TEXT NOT NULL,
                    category_label TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence INTEGER NOT NULL,
                    reports INTEGER NOT NULL,
                    targets INTEGER NOT NULL,
                    observed_at TEXT NOT NULL,
                    valid_until TEXT,
                    description TEXT NOT NULL,
                    lat REAL NOT NULL,
                    lon REAL NOT NULL,
                    country_code TEXT,
                    country TEXT,
                    city TEXT,
                    asn TEXT,
                    org TEXT,
                    synced_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_observed_at ON alerts(observed_at DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_category ON alerts(category);
                CREATE INDEX IF NOT EXISTS idx_alerts_source ON alerts(source);

                CREATE TABLE IF NOT EXISTS sync_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            # Migração segura para bases de dados criadas antes do suporte meteorológico
            existing_cols = {
                row["name"] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()
            }
            if "domain" not in existing_cols:
                conn.execute("ALTER TABLE alerts ADD COLUMN domain TEXT NOT NULL DEFAULT 'cyber'")
            if "title" not in existing_cols:
                conn.execute("ALTER TABLE alerts ADD COLUMN title TEXT")
            if "valid_until" not in existing_cols:
                conn.execute("ALTER TABLE alerts ADD COLUMN valid_until TEXT")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_domain ON alerts(domain)")

    def get_geoip_batch(self, ips: List[str], max_age_days: int = 7) -> Dict[str, GeoLocation]:
        if not ips:
            return {}
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max_age_days)).replace(
            microsecond=0
        ).isoformat().replace("+00:00", "Z")
        placeholders = ",".join("?" for _ in ips)
        query = (
            f"SELECT ip, lat, lon, country_code, country, city, asn, org "
            f"FROM geoip_cache WHERE ip IN ({placeholders}) AND updated_at >= ?"
        )
        results: Dict[str, GeoLocation] = {}
        with self._connect() as conn:
            rows = conn.execute(query, [*ips, cutoff]).fetchall()
            for row in rows:
                results[row["ip"]] = GeoLocation(
                    lat=row["lat"],
                    lon=row["lon"],
                    country_code=row["country_code"],
                    country=row["country"],
                    city=row["city"],
                    asn=row["asn"],
                    org=row["org"],
                )
        return results

    def put_geoip_batch(self, entries: Dict[str, GeoLocation]) -> None:
        if not entries:
            return
        now = utc_now_iso()
        rows = [
            (
                ip,
                geo.lat,
                geo.lon,
                geo.country_code,
                geo.country,
                geo.city,
                geo.asn,
                geo.org,
                now,
            )
            for ip, geo in entries.items()
        ]
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO geoip_cache (ip, lat, lon, country_code, country, city, asn, org, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    lat=excluded.lat,
                    lon=excluded.lon,
                    country_code=excluded.country_code,
                    country=excluded.country,
                    city=excluded.city,
                    asn=excluded.asn,
                    org=excluded.org,
                    updated_at=excluded.updated_at
                """,
                rows,
            )

    def upsert_alerts(self, alerts: List[ThreatAlert], clear_demo: bool = False) -> int:
        if not alerts:
            return 0
        now = utc_now_iso()
        rows = [
            (
                a.id,
                a.ip,
                a.domain,
                a.title,
                a.source,
                a.category,
                a.category_label,
                a.severity,
                a.confidence,
                a.reports,
                a.targets,
                a.observed_at,
                a.valid_until,
                a.description,
                a.geo.lat,
                a.geo.lon,
                a.geo.country_code,
                a.geo.country,
                a.geo.city,
                a.geo.asn,
                a.geo.org,
                now,
            )
            for a in alerts
        ]
        with self._connect() as conn:
            if clear_demo:
                conn.execute("DELETE FROM alerts WHERE source = 'demo'")
            conn.executemany(
                """
                INSERT INTO alerts (
                    id, ip, domain, title, source, category, category_label, severity, confidence,
                    reports, targets, observed_at, valid_until, description,
                    lat, lon, country_code, country, city, asn, org, synced_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    domain=excluded.domain,
                    title=excluded.title,
                    category=excluded.category,
                    category_label=excluded.category_label,
                    severity=excluded.severity,
                    confidence=excluded.confidence,
                    reports=excluded.reports,
                    targets=excluded.targets,
                    observed_at=excluded.observed_at,
                    valid_until=excluded.valid_until,
                    description=excluded.description,
                    lat=excluded.lat,
                    lon=excluded.lon,
                    country_code=excluded.country_code,
                    country=excluded.country,
                    city=excluded.city,
                    asn=excluded.asn,
                    org=excluded.org,
                    synced_at=excluded.synced_at
                """,
                rows,
            )
        return len(rows)

    def delete_alerts_by_source(self, source: str) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM alerts WHERE source = ?", (source,))
            return cur.rowcount

    def prune_old_alerts(self, retention_hours: int) -> int:
        now_iso = utc_now_iso()
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=retention_hours)).replace(
            microsecond=0
        ).isoformat().replace("+00:00", "Z")
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM alerts WHERE observed_at < ? AND (valid_until IS NULL OR valid_until < ?)",
                (cutoff, now_iso),
            )
            return cur.rowcount

    def list_alerts(
        self,
        domain: Optional[str] = None,
        category: Optional[str] = None,
        source: Optional[str] = None,
        severity: Optional[str] = None,
        since_hours: Optional[int] = None,
        limit: int = 100,
    ) -> List[ThreatAlert]:
        clauses: List[str] = []
        params: List[object] = []

        if domain:
            clauses.append("domain = ?")
            params.append(domain)
        if category:
            clauses.append("category = ?")
            params.append(category)
        if source:
            clauses.append("source = ?")
            params.append(source)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if since_hours is not None:
            now_iso = utc_now_iso()
            cutoff = (datetime.now(timezone.utc) - timedelta(hours=since_hours)).replace(
                microsecond=0
            ).isoformat().replace("+00:00", "Z")
            clauses.append("(observed_at >= ? OR (valid_until IS NOT NULL AND valid_until >= ?))")
            params.extend([cutoff, now_iso])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            f"SELECT * FROM alerts {where} "
            f"ORDER BY observed_at DESC, reports DESC LIMIT ?"
        )
        params.append(max(1, min(500, limit)))

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        return [
            ThreatAlert(
                id=r["id"],
                ip=r["ip"],
                domain=r["domain"] or "cyber",
                title=r["title"],
                source=r["source"],
                category=r["category"],
                category_label=r["category_label"],
                severity=r["severity"],
                confidence=r["confidence"],
                reports=r["reports"],
                targets=r["targets"],
                observed_at=r["observed_at"],
                valid_until=r["valid_until"],
                description=r["description"],
                geo=GeoLocation(
                    lat=r["lat"],
                    lon=r["lon"],
                    country_code=r["country_code"],
                    country=r["country"],
                    city=r["city"],
                    asn=r["asn"],
                    org=r["org"],
                ),
            )
            for r in rows
        ]

    def count_alerts(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM alerts").fetchone()
            return int(row["c"]) if row else 0

    def count_geoip_cache(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM geoip_cache").fetchone()
            return int(row["c"]) if row else 0

    def set_meta(self, key: str, value: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sync_meta (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value
                """,
                (key, value),
            )

    def get_meta(self, key: str) -> Optional[str]:
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM sync_meta WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else None
