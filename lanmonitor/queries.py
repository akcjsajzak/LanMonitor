"""Read-only queries behind the pages."""

import ipaddress
import sqlite3
from collections import defaultdict
from datetime import datetime

from .db import get_setting
from .rules import SEVERITIES
from .scheduler import next_occurrence

# Raw printing, LPD, IPP and camera streams: hardware known to react badly to vuln scripts.
FRAGILE_PORTS = {9100: "printer", 515: "printer", 631: "printer", 554: "camera"}

SEVERITY_ORDER = "CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"


def _ip_key(ip: str | None) -> int:
    return int(ipaddress.ip_address(ip)) if ip else 0


def review_count(c: sqlite3.Connection) -> int:
    return c.execute("SELECT COUNT(*) FROM events WHERE needs_review = 1 AND low_priority = 0").fetchone()[0]


def status(c: sqlite3.Connection) -> dict:
    """The line in the page header."""
    counts = dict(
        c.execute("SELECT status, COUNT(*) FROM scans WHERE status IN ('queued', 'running') GROUP BY status").fetchall()
    )
    last = c.execute("SELECT * FROM scans WHERE profile = 'discovery' AND status != 'running' ORDER BY id DESC LIMIT 1")
    return {
        "running": counts.get("running", 0),
        "queued": counts.get("queued", 0),
        "paused": get_setting(c, "paused") == "1",
        "last_discovery": last.fetchone(),
    }


def home(c: sqlite3.Connection) -> dict:
    count = lambda sql: c.execute(sql).fetchone()[0]  # noqa: E731
    severities = dict.fromkeys(SEVERITIES, 0)
    severities |= dict(
        c.execute("SELECT severity, COUNT(*) FROM findings WHERE active = 1 AND dismissed = 0 GROUP BY severity")
    )
    review = c.execute(
        "SELECT e.*, d.label, d.ip, d.mac, d.vendor, d.known, d.scan_mode, d.last_port_scan,"
        " (SELECT GROUP_CONCAT(port || '/' || proto, ', ') FROM (SELECT port, proto FROM services"
        "  WHERE device_id = d.id AND is_open = 1 ORDER BY proto, port LIMIT 8)) AS ports"
        " FROM events e LEFT JOIN device_view d ON d.id = e.device_id"
        " WHERE e.needs_review = 1 ORDER BY e.id DESC LIMIT 200"
    ).fetchall()
    fragile = c.execute(
        "SELECT d.id, d.label, d.ip, MIN(s.port) AS port FROM device_view d JOIN services s ON s.device_id = d.id"
        f" WHERE d.scan_mode = 'full' AND d.fragile_ack = 0 AND s.is_open = 1 AND s.proto = 'tcp'"
        f" AND s.port IN ({','.join(map(str, FRAGILE_PORTS))}) GROUP BY d.id ORDER BY d.id"
    ).fetchall()
    now, clock = datetime.now(), get_setting(c, "nightly_time")
    vuln_on = get_setting(c, "vuln_enabled") == "1"
    return {
        "online": count("SELECT COUNT(*) FROM devices WHERE online = 1"),
        "total": count("SELECT COUNT(*) FROM devices"),
        "unknown": count("SELECT COUNT(*) FROM devices WHERE known = 0"),
        "open_ports": count("SELECT COUNT(*) FROM services WHERE is_open = 1"),
        "severities": severities,
        "review": [e for e in review if not e["low_priority"]],
        "review_low": [e for e in review if e["low_priority"]],
        "fragile": [{**row, "looks_like": FRAGILE_PORTS[row["port"]]} for row in fragile] if vuln_on else [],
        "activity": activity(c, limit=25),
        "next_nightly": next_occurrence(now, clock).timestamp(),
        "next_weekly": next_occurrence(now, clock, int(get_setting(c, "weekly_day"))).timestamp(),
        "vuln_enabled": vuln_on,
    }


def activity(c: sqlite3.Connection, device_id: int | None = None, limit: int = 100) -> list[sqlite3.Row]:
    return c.execute(
        "SELECT e.*, d.label FROM events e LEFT JOIN device_view d ON d.id = e.device_id"
        " WHERE (? IS NULL OR e.device_id = ?) ORDER BY e.id DESC LIMIT ?",
        (device_id, device_id, limit),
    ).fetchall()


DEVICE_FILTERS = {
    "all": ("All", lambda d: True),
    "online": ("Online", lambda d: d["online"]),
    "unknown": ("Unknown", lambda d: not d["known"]),
    "private": ("Private MAC", lambda d: d["private_mac"]),
    "excluded": ("Limited scanning", lambda d: d["scan_mode"] != "full"),
}


def devices(c: sqlite3.Connection, show: str = "all", search: str = "") -> dict:
    ports = defaultdict(list)
    for row in c.execute("SELECT * FROM services WHERE is_open = 1 ORDER BY proto, port"):
        ports[row["device_id"]].append(row)
    risks = defaultdict(list)
    for row in c.execute(f"SELECT * FROM findings f WHERE active = 1 AND dismissed = 0 ORDER BY {SEVERITY_ORDER}"):
        risks[row["device_id"]].append(row)
    rows = [
        {**row, "ports": ports[row["id"]], "risks": risks[row["id"]]} for row in c.execute("SELECT * FROM device_view")
    ]
    if search:
        needle, fields = search.lower(), ("label", "hostname", "ip", "mac", "vendor", "kind", "notes")
        rows = [d for d in rows if any(needle in (d[field] or "").lower() for field in fields)]
    counts = {key: (label, sum(1 for d in rows if test(d))) for key, (label, test) in DEVICE_FILTERS.items()}
    rows = [d for d in rows if DEVICE_FILTERS[show][1](d)]
    rows.sort(key=lambda d: (not d["online"], _ip_key(d["ip"])))
    return {"devices": rows, "counts": counts}


def device(c: sqlite3.Connection, device_id: int) -> dict | None:
    row = c.execute("SELECT * FROM device_view WHERE id = ?", (device_id,)).fetchone()
    if row is None:
        return None
    of_device = lambda sql: c.execute(sql, (device_id,)).fetchall()  # noqa: E731
    services = of_device("SELECT * FROM services WHERE device_id = ? ORDER BY proto, port")
    open_tcp = {s["port"] for s in services if s["is_open"] and s["proto"] == "tcp"}
    fragile = next((kind for port, kind in FRAGILE_PORTS.items() if port in open_tcp), None)
    others = c.execute("SELECT id, label, ip, mac FROM device_view WHERE id != ? ORDER BY label", (device_id,))
    return {
        "device": row,
        "open": [s for s in services if s["is_open"]],
        "closed": [s for s in services if not s["is_open"]],
        "findings": of_device(
            f"SELECT * FROM findings f WHERE device_id = ? AND active = 1 ORDER BY dismissed, {SEVERITY_ORDER}, port"
        ),
        "macs": of_device("SELECT * FROM macs WHERE device_id = ? ORDER BY last_seen DESC"),
        "addresses": of_device("SELECT * FROM addresses WHERE device_id = ? ORDER BY last_seen DESC, ip LIMIT 10"),
        "events": activity(c, device_id, 50),
        "scans": of_device("SELECT * FROM scans WHERE device_id = ? ORDER BY id DESC LIMIT 10"),
        "active_scans": of_device(
            "SELECT * FROM scans WHERE device_id = ? AND status IN ('queued', 'running') ORDER BY id"
        ),
        "others": others.fetchall(),
        "fragile": fragile,
    }


def services_by_port(c: sqlite3.Connection, search: str = "") -> list[dict]:
    groups: dict[tuple, dict] = {}
    rows = c.execute(
        "SELECT s.*, d.label, d.ip, d.online FROM services s JOIN device_view d ON d.id = s.device_id"
        " WHERE s.is_open = 1 ORDER BY s.port, s.proto, d.label"
    )
    needle = search.lower()
    for row in rows:
        if needle and not any(
            needle in str(row[f] or "").lower() for f in ("port", "name", "product", "version", "label", "ip")
        ):
            continue
        group = groups.setdefault((row["port"], row["proto"]), {**row, "entries": []})
        group["entries"].append(row)
    return list(groups.values())


def findings(c: sqlite3.Connection) -> dict:
    rows = c.execute(
        "SELECT f.*, d.label, d.ip FROM findings f JOIN device_view d ON d.id = f.device_id"
        f" WHERE f.active = 1 ORDER BY {SEVERITY_ORDER}, f.title, d.label"
    ).fetchall()
    return {
        "open": [f for f in rows if not f["dismissed"]],
        "dismissed": [f for f in rows if f["dismissed"]],
    }


def scans(c: sqlite3.Connection) -> dict:
    columns = "s.id, s.profile, s.cause, s.device_id, s.status, s.queued_at, s.started_at, s.finished_at, s.summary"
    source = "FROM scans s LEFT JOIN device_view d ON d.id = s.device_id"
    return {
        "active": c.execute(
            f"SELECT {columns}, d.label {source} WHERE s.status IN ('running', 'queued')"
            " ORDER BY s.status = 'queued', CASE s.cause WHEN 'manual' THEN 0 WHEN 'new device' THEN 1 ELSE 2 END, s.id"
        ).fetchall(),
        "finished": c.execute(
            f"SELECT {columns}, d.label {source} WHERE s.status NOT IN ('running', 'queued')"
            " AND (s.profile != 'discovery' OR s.status = 'failed') ORDER BY s.finished_at DESC, s.id DESC LIMIT 100"
        ).fetchall(),
        "owed": c.execute(
            "SELECT COUNT(*) FROM devices WHERE (pending_ports IS NOT NULL OR pending_vuln = 1) AND online = 0"
        ).fetchone()[0],
        "paused": get_setting(c, "paused") == "1",
    }
