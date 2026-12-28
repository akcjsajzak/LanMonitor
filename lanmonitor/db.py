"""SQLite storage: schema, connections and the key/value settings table."""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

DEFAULT_SETTINGS = {
    "subnets": "",  # blank: detect from the default route
    "discovery_minutes": "5",
    "nightly_time": "03:00",
    "weekly_day": "6",  # Monday is 0, as in datetime.weekday()
    "vuln_enabled": "1",
    "paused": "0",
}

# One entry per schema version. Never edit an entry that has shipped; append a new one.
MIGRATIONS = [
    """
    CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);

    CREATE TABLE devices (
        id INTEGER PRIMARY KEY,
        -- Yours to edit
        name TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '',
        known INTEGER NOT NULL DEFAULT 0,
        scan_mode TEXT NOT NULL DEFAULT 'full' CHECK (scan_mode IN ('full', 'ports', 'discovery')),
        fragile_ack INTEGER NOT NULL DEFAULT 0,
        -- Observed
        hostname TEXT NOT NULL DEFAULT '',
        vendor TEXT NOT NULL DEFAULT '',
        private_mac INTEGER NOT NULL DEFAULT 0,
        is_self INTEGER NOT NULL DEFAULT 0,
        online INTEGER NOT NULL DEFAULT 1,
        missed INTEGER NOT NULL DEFAULT 0,
        host_scripts TEXT NOT NULL DEFAULT '{}',
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        -- Every port ever looked at. A port found open outside this set is newly
        -- *looked at*, not newly *opened*, and must not be reported as a change.
        covered_tcp TEXT NOT NULL DEFAULT '',
        covered_udp TEXT NOT NULL DEFAULT '',
        last_port_scan INTEGER,
        last_deep_scan INTEGER,
        last_vuln_scan INTEGER,
        -- Scans owed to this device, started the next time it is seen online.
        pending_ports TEXT CHECK (pending_ports IN ('standard', 'deep')),
        pending_vuln INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE macs (
        mac TEXT PRIMARY KEY,
        device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        vendor TEXT NOT NULL DEFAULT '',
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL
    );
    CREATE INDEX macs_device ON macs(device_id);

    CREATE TABLE addresses (
        device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        ip TEXT NOT NULL,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        PRIMARY KEY (device_id, ip)
    );
    CREATE INDEX addresses_ip ON addresses(ip);

    CREATE TABLE services (
        id INTEGER PRIMARY KEY,
        device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        proto TEXT NOT NULL,
        port INTEGER NOT NULL,
        is_open INTEGER NOT NULL DEFAULT 1,
        name TEXT NOT NULL DEFAULT '',
        product TEXT NOT NULL DEFAULT '',
        version TEXT NOT NULL DEFAULT '',
        extrainfo TEXT NOT NULL DEFAULT '',
        tunnel TEXT NOT NULL DEFAULT '',
        scripts TEXT NOT NULL DEFAULT '{}',
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        closed_at INTEGER,
        UNIQUE (device_id, proto, port)
    );

    CREATE TABLE findings (
        id INTEGER PRIMARY KEY,
        device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        key TEXT NOT NULL,
        source TEXT NOT NULL CHECK (source IN ('rule', 'vuln')),
        severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
        title TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '',
        fix TEXT NOT NULL DEFAULT '',
        proto TEXT,
        port INTEGER,
        active INTEGER NOT NULL DEFAULT 1,
        dismissed INTEGER NOT NULL DEFAULT 0,
        note TEXT NOT NULL DEFAULT '',
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        UNIQUE (device_id, key)
    );

    CREATE TABLE events (
        id INTEGER PRIMARY KEY,
        at INTEGER NOT NULL,
        kind TEXT NOT NULL,
        device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE,
        summary TEXT NOT NULL,
        severity TEXT,
        low_priority INTEGER NOT NULL DEFAULT 0,
        needs_review INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX events_review ON events(id) WHERE needs_review = 1;
    CREATE INDEX events_device ON events(device_id, id);

    CREATE TABLE scans (
        id INTEGER PRIMARY KEY,
        profile TEXT NOT NULL CHECK (profile IN ('discovery', 'standard', 'deep', 'vuln')),
        cause TEXT NOT NULL CHECK (cause IN ('manual', 'new device', 'schedule')),
        device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE,
        status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'done', 'offline', 'failed', 'cancelled')),
        queued_at INTEGER NOT NULL,
        started_at INTEGER,
        finished_at INTEGER,
        summary TEXT NOT NULL DEFAULT '',
        command TEXT NOT NULL DEFAULT '',
        output BLOB
    );
    CREATE INDEX scans_status ON scans(status);
    CREATE INDEX scans_device ON scans(device_id, id);

    CREATE VIEW device_view AS
    SELECT d.*, a.ip, m.mac,
           COALESCE(NULLIF(d.name, ''), NULLIF(d.hostname, ''),
                    CASE WHEN d.vendor != '' THEN d.vendor || ' (' || a.ip || ')' END,
                    a.ip, 'Device ' || d.id) AS label
    FROM devices d
    LEFT JOIN addresses a ON a.rowid = (
        SELECT rowid FROM addresses WHERE device_id = d.id ORDER BY last_seen DESC, first_seen, ip LIMIT 1)
    LEFT JOIN macs m ON m.rowid = (
        SELECT rowid FROM macs WHERE device_id = d.id ORDER BY last_seen DESC, mac LIMIT 1);
    """,
]


class Database:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._open() as c:
            c.execute("PRAGMA journal_mode = WAL")
            version = c.execute("PRAGMA user_version").fetchone()[0]
            for number, script in enumerate(MIGRATIONS[version:], start=version + 1):
                c.executescript(f"BEGIN; {script}; PRAGMA user_version = {number}; COMMIT;")

    @contextmanager
    def _open(self) -> Iterator[sqlite3.Connection]:
        c = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        try:
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA foreign_keys = ON")
            c.execute("PRAGMA synchronous = NORMAL")
            yield c
        finally:
            c.close()

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        with self._open() as c:
            c.execute("BEGIN")  # one consistent snapshot for the whole page
            yield c

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        with self._open() as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
            except BaseException:
                c.execute("ROLLBACK")
                raise
            c.execute("COMMIT")


def get_setting(c: sqlite3.Connection, key: str) -> str:
    row = c.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row[0] if row else DEFAULT_SETTINGS.get(key, "")


def set_setting(c: sqlite3.Connection, key: str, value: str) -> None:
    c.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        (key, value),
    )
