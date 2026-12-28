"""Folding scan results into the inventory, and recording what changed.

Everything here is plain functions on an open database transaction: no nmap, no clock,
no web. The change feed is only useful if it can be believed, so most of the care goes
into *not* reporting things that did not happen.
"""

import json
import sqlite3

from . import network, rules
from . import ports as portsets
from .nmap import Host, Port, Result

# Sleeping phones skip the odd ping. Offline means this many discoveries missed in a row.
MISSES_UNTIL_OFFLINE = 3
# From here up, systems hand out ports at random (RPC, AirPlay, casting), so a new one is
# rarely news. Such changes are kept, but filed under "probably noise".
DYNAMIC_PORTS_FROM = 32768
# A proxy-ARP router can answer for a whole subnet; don't scan "it" hundreds of times.
MAX_IPS_PER_DEVICE = 8

DISCOVERY_RETENTION = 3 * 86400
SCAN_RETENTION = 90 * 86400

Key = tuple[str, int]


def add_event(
    c: sqlite3.Connection,
    now: int,
    kind: str,
    device_id: int | None,
    summary: str,
    *,
    review: bool = False,
    low: bool = False,
    severity: str | None = None,
) -> None:
    c.execute(
        "INSERT INTO events (at, kind, device_id, summary, needs_review, low_priority, severity)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (now, kind, device_id, summary, review, low, severity),
    )


def current_ips(c: sqlite3.Connection, device_id: int) -> list[str]:
    """Addresses the device had the last time it was seen."""
    rows = c.execute(
        "SELECT a.ip FROM addresses a JOIN devices d ON d.id = a.device_id"
        " WHERE d.id = ? AND a.last_seen = d.last_seen ORDER BY a.first_seen, a.ip LIMIT ?",
        (device_id, MAX_IPS_PER_DEVICE),
    )
    return [row["ip"] for row in rows]


def only_this_device(c: sqlite3.Connection, device_id: int, result: Result) -> Result:
    """Drop hosts that turn out to be another device.

    DHCP may have handed this device's last known address to something else, whose ports
    would otherwise be recorded here.
    """
    macs = {row["mac"] for row in c.execute("SELECT mac FROM macs WHERE device_id = ?", (device_id,))}
    return Result([h for h in result.hosts if not macs or not h.mac or h.mac in macs], result.covered)


# --- Discovery -------------------------------------------------------------------------


def apply_discovery(c: sqlite3.Connection, hosts: list[Host], now: int) -> str:
    first_ever = c.execute("SELECT NOT EXISTS (SELECT 1 FROM devices)").fetchone()[0]
    ips_before: dict[int, list[str]] = {}
    ips_now: dict[int, set[str]] = {}
    created = 0

    for host in hosts:
        device_id = _find_device(c, host)
        if device_id is None:
            device_id = _create_device(c, host, now, announce=not first_ever)
            created += 1
        elif device_id not in ips_now:
            ips_before[device_id] = current_ips(c, device_id)
        ips_now.setdefault(device_id, set()).add(host.ip)
        _touch(c, device_id, host, now)

    for device_id, before in ips_before.items():
        if before and not ips_now[device_id] & set(before):
            new = ", ".join(sorted(ips_now[device_id]))
            add_event(c, now, "ip_changed", device_id, f"Address changed from {', '.join(before)} to {new}")

    placeholders = ",".join("?" * len(ips_now))
    c.execute(
        f"UPDATE devices SET missed = missed + 1, online = (missed + 1 < ?)"
        f" WHERE online = 1 AND id NOT IN ({placeholders})",
        (MISSES_UNTIL_OFFLINE, *ips_now),
    )
    if first_ever and created:
        add_event(
            c, now, "baseline", None,
            f"First scan found {created} devices. Check the list, then mark the ones you recognise as known.",
            review=True,
        )  # fmt: skip
    return f"{len(ips_now)} devices online" + (f", {created} new" if created else "")


def _find_device(c: sqlite3.Connection, host: Host) -> int | None:
    if host.mac:
        row = c.execute("SELECT device_id FROM macs WHERE mac = ?", (host.mac,)).fetchone()
    else:
        # No MAC (a routed subnet): the address is the only identity available.
        row = c.execute(
            "SELECT a.device_id FROM addresses a WHERE a.ip = ?"
            " AND NOT EXISTS (SELECT 1 FROM macs m WHERE m.device_id = a.device_id)"
            " ORDER BY a.last_seen DESC LIMIT 1",
            (host.ip,),
        ).fetchone()
    return row["device_id"] if row else None


def _create_device(c: sqlite3.Connection, host: Host, now: int, announce: bool) -> int:
    private = bool(host.mac) and not host.is_self and network.is_private_mac(host.mac, host.vendor)
    device_id = c.execute(
        "INSERT INTO devices (vendor, private_mac, is_self, known, first_seen, last_seen, pending_ports)"
        " VALUES (?, ?, ?, ?, ?, ?, 'standard')",
        (host.vendor, private, host.is_self, host.is_self, now, now),
    ).lastrowid
    if announce and not host.is_self:
        what = "New device with a private MAC" if private else "New device"
        maker = f" made by {host.vendor}" if host.vendor else ""
        add_event(c, now, "device_new", device_id, f"{what}{maker} at {host.ip}", review=True, low=private)
    return device_id


def _touch(c: sqlite3.Connection, device_id: int, host: Host, now: int) -> None:
    c.execute(
        "UPDATE devices SET online = 1, missed = 0, last_seen = ?,"
        " hostname = COALESCE(NULLIF(?, ''), hostname), vendor = COALESCE(NULLIF(?, ''), vendor) WHERE id = ?",
        (now, host.hostname, host.vendor, device_id),
    )
    c.execute(
        "INSERT INTO addresses (device_id, ip, first_seen, last_seen) VALUES (?, ?, ?, ?)"
        " ON CONFLICT (device_id, ip) DO UPDATE SET last_seen = excluded.last_seen",
        (device_id, host.ip, now, now),
    )
    if host.mac:
        c.execute(
            "INSERT INTO macs (mac, device_id, vendor, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT (mac) DO UPDATE SET last_seen = excluded.last_seen",
            (host.mac, device_id, host.vendor, now, now),
        )


# --- Port scans ------------------------------------------------------------------------


def _open_ports(hosts: list[Host]) -> dict[Key, Port]:
    return {port.key: port for host in hosts for port in host.ports if port.state == "open"}


def missing_ports(c: sqlite3.Connection, device_id: int, result: Result) -> set[Key]:
    """Ports we believed open, that this scan looked at and did not find open."""
    rows = c.execute("SELECT proto, port FROM services WHERE device_id = ? AND is_open = 1", (device_id,))
    believed = {(row["proto"], row["port"]) for row in rows}
    return (believed & result.covered) - _open_ports(result.hosts).keys()


def confirmed_closed(missing: set[Key], second_look: Result) -> set[Key]:
    """Of the missing ports, those a second scan agrees are gone.

    If the device no longer answers at all, it fell asleep mid-scan and nothing can be
    concluded. UDP silence proves nothing either: only an explicit "closed" counts.
    """
    if not second_look.hosts or any(host.timed_out for host in second_look.hosts):
        return set()
    states: dict[Key, set[str]] = {}
    for host in second_look.hosts:
        for port in host.ports:
            states.setdefault(port.key, set()).add(port.state)
    closed = set()
    for key in missing:
        seen = states.get(key, set())
        if key[0] == "udp":
            gone = seen == {"closed"}
        else:
            gone = "open" not in seen
        if gone:
            closed.add(key)
    return closed


def apply_port_scan(
    c: sqlite3.Connection, device_id: int, profile: str, result: Result, closed: set[Key], now: int
) -> str:
    device = c.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
    covered_before = {("tcp", p) for p in portsets.parse(device["covered_tcp"])}
    covered_before |= {("udp", p) for p in portsets.parse(device["covered_udp"])}
    existing = {
        (row["proto"], row["port"]): row
        for row in c.execute("SELECT * FROM services WHERE device_id = ?", (device_id,))
    }
    found = _open_ports(result.hosts)
    baseline: list[Port] = []
    opened = 0

    for key, port in sorted(found.items()):
        before = existing.get(key)
        _save_service(c, device_id, before, port, now)
        if before is None and key not in covered_before:
            baseline.append(port)
        elif before is None or not before["is_open"]:
            opened += 1
            verb = "opened" if before is None else "opened again"
            low = key[0] == "tcp" and key[1] >= DYNAMIC_PORTS_FROM
            add_event(c, now, "port_opened", device_id, f"Port {_describe(port)} {verb}", review=True, low=low)
        else:
            _report_software_change(c, device_id, before, port, now)

    for proto, number in sorted(closed):
        c.execute(
            "UPDATE services SET is_open = 0, closed_at = ? WHERE device_id = ? AND proto = ? AND port = ?",
            (now, device_id, proto, number),
        )
        add_event(c, now, "port_closed", device_id, f"Port {number}/{proto} closed")

    if not covered_before:
        add_event(c, now, "ports_baseline", device_id, f"First port scan: {_count(len(baseline), 'open port')}")
    elif baseline:
        listed = ", ".join(_describe(port) for port in baseline)
        add_event(c, now, "ports_baseline", device_id, f"Ports checked for the first time, open: {listed}")

    host_scripts = json.loads(device["host_scripts"])
    for host in result.hosts:
        host_scripts.update(host.scripts)
    covered = covered_before | result.covered
    c.execute(
        "UPDATE devices SET covered_tcp = ?, covered_udp = ?, host_scripts = ?, last_port_scan = ?,"
        " last_deep_scan = CASE WHEN ? = 'deep' THEN ? ELSE last_deep_scan END,"
        " hostname = COALESCE(NULLIF(hostname, ''), ?) WHERE id = ?",
        (
            portsets.compact({p for proto, p in covered if proto == "tcp"}),
            portsets.compact({p for proto, p in covered if proto == "udp"}),
            json.dumps(host_scripts), now, profile, now, _netbios_name(host_scripts), device_id,
        ),
    )  # fmt: skip
    refresh_rules(c, device_id, now, quiet={port.key for port in baseline})

    parts = [_count(len(found), "open port")]
    if opened:
        parts.append(f"{opened} newly opened")
    if closed:
        parts.append(f"{len(closed)} closed")
    return ", ".join(parts)


def _save_service(c: sqlite3.Connection, device_id: int, before: sqlite3.Row | None, port: Port, now: int) -> None:
    # Version detection is not perfectly repeatable. A vaguer answer than last time
    # ("tcpwrapped", or a guess from the port number) must not wipe out a good one.
    keep = before is not None and before["name"] and (not port.probed or port.name == "tcpwrapped")
    identity = before if keep else None
    name, product, version, extrainfo, tunnel = (
        identity[field] if identity else getattr(port, field)
        for field in ("name", "product", "version", "extrainfo", "tunnel")
    )
    c.execute(
        "INSERT INTO services (device_id, proto, port, name, product, version, extrainfo, tunnel, scripts,"
        " first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT (device_id, proto, port) DO UPDATE SET is_open = 1, closed_at = NULL,"
        " name = excluded.name, product = excluded.product, version = excluded.version,"
        " extrainfo = excluded.extrainfo, tunnel = excluded.tunnel, scripts = excluded.scripts,"
        " last_seen = excluded.last_seen",
        (
            device_id, port.proto, port.number, name, product, version, extrainfo, tunnel,
            json.dumps(port.scripts), now, now,
        ),
    )  # fmt: skip


def _report_software_change(c: sqlite3.Connection, device_id: int, before: sqlite3.Row, port: Port, now: int) -> None:
    where = f"{port.number}/{port.proto}"
    if not (before["product"] and port.product):
        return
    old, new = before["product"].lower(), port.product.lower()
    if old != new and (old in new or new in old):
        return  # the same software, described in more or less detail
    if old != new:
        summary = f"Port {where} now runs {port.product} instead of {before['product']}"
        add_event(c, now, "service_changed", device_id, summary, review=True)
    elif before["version"] and port.version and before["version"] != port.version:
        summary = f"{port.product} on {where} went from {before['version']} to {port.version}"
        add_event(c, now, "service_updated", device_id, summary)


def _describe(port: Port) -> str:
    what = port.product or port.name
    return f"{port.number}/{port.proto}" + (f" ({what})" if what else "")


def _count(number: int, singular: str, plural: str | None = None) -> str:
    return f"{number} {singular if number == 1 else plural or singular + 's'}"


def _netbios_name(host_scripts: dict) -> str:
    data = host_scripts.get("nbstat", {}).get("data")
    name = data.get("server_name") if isinstance(data, dict) else None
    return name if isinstance(name, str) and name != "<unknown>" else ""


# --- Findings --------------------------------------------------------------------------


def refresh_rules(c: sqlite3.Connection, device_id: int, now: int, quiet: set[Key] = frozenset()) -> None:
    """Re-evaluate the risk rules. Findings on `quiet` ports are recorded, not announced."""
    services = c.execute("SELECT * FROM services WHERE device_id = ? AND is_open = 1", (device_id,)).fetchall()
    host_scripts = c.execute("SELECT host_scripts FROM devices WHERE id = ?", (device_id,)).fetchone()[0]
    found = rules.evaluate([rules.Service.from_row(row) for row in services], json.loads(host_scripts))
    open_ports = {(row["proto"], row["port"]) for row in services}
    # Host-level results outlive the port they came from; don't keep them once it closed.
    found = [f for f in found if (f.proto, f.port) in open_ports]
    _sync_findings(c, device_id, "rule", found, now, quiet)


def apply_vuln_scan(c: sqlite3.Connection, device_id: int, result: Result, now: int) -> str:
    found = []
    for host in result.hosts:
        found += rules.vuln_findings(host.scripts)
        for port in host.ports:
            found += rules.vuln_findings(port.scripts, port.proto, port.number)
    _sync_findings(c, device_id, "vuln", found, now, frozenset())
    c.execute("UPDATE devices SET last_vuln_scan = ? WHERE id = ?", (now, device_id))
    return _count(len({finding.key for finding in found}), "possible vulnerability", "possible vulnerabilities")


def _sync_findings(
    c: sqlite3.Connection, device_id: int, source: str, found: list[rules.Finding], now: int, quiet: set[Key]
) -> None:
    existing = {
        row["key"]: row
        for row in c.execute("SELECT * FROM findings WHERE device_id = ? AND source = ?", (device_id, source))
    }
    found_by_key = {finding.key: finding for finding in found}

    for key, finding in found_by_key.items():
        before = existing.get(key)
        c.execute(
            "INSERT INTO findings (device_id, key, source, severity, title, detail, fix, proto, port, first_seen,"
            " last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT (device_id, key) DO UPDATE SET active = 1, severity = excluded.severity,"
            " title = excluded.title, detail = excluded.detail, fix = excluded.fix, last_seen = excluded.last_seen",
            (
                device_id, key, source, finding.severity, finding.title, finding.detail, finding.fix,
                finding.proto, finding.port, now, now,
            ),
        )  # fmt: skip
        is_news = before is None or (not before["active"] and not before["dismissed"])
        if is_news and (finding.proto, finding.port) not in quiet:
            where = f" on {finding.port}/{finding.proto}" if finding.port else ""
            add_event(
                c, now, "finding", device_id, f"{finding.title}{where}",
                review=finding.severity in ("critical", "high"), severity=finding.severity,
            )  # fmt: skip

    for key, row in existing.items():
        if row["active"] and key not in found_by_key:
            c.execute("UPDATE findings SET active = 0 WHERE id = ?", (row["id"],))
            if not row["dismissed"]:
                add_event(c, now, "finding_resolved", device_id, f"No longer found: {row['title']}")


# --- The scan queue --------------------------------------------------------------------


def enqueue(c: sqlite3.Connection, device_id: int, profile: str, cause: str, now: int) -> bool:
    waiting = c.execute(
        "SELECT 1 FROM scans WHERE device_id = ? AND profile = ? AND status IN ('queued', 'running')",
        (device_id, profile),
    ).fetchone()
    if waiting:
        return False
    c.execute(
        "INSERT INTO scans (profile, cause, device_id, status, queued_at) VALUES (?, ?, ?, 'queued', ?)",
        (profile, cause, device_id, now),
    )
    return True


def owe_scans(c: sqlite3.Connection, weekly: bool, vuln: bool) -> None:
    """Note that every device is due a scan. `start_owed_scans` begins them as devices appear."""
    if weekly:
        c.execute("UPDATE devices SET pending_ports = 'deep' WHERE scan_mode != 'discovery'")
        if vuln:
            c.execute("UPDATE devices SET pending_vuln = 1 WHERE scan_mode = 'full'")
    else:
        c.execute(
            "UPDATE devices SET pending_ports = 'standard' WHERE scan_mode != 'discovery' AND pending_ports IS NULL"
        )


def start_owed_scans(c: sqlite3.Connection, now: int, device_id: int | None = None) -> None:
    """Queue owed scans for devices that answered the latest discovery.

    The vuln scan waits for the port scan, because it only probes ports known to be open.
    """
    rows = c.execute(
        "SELECT d.* FROM devices d WHERE d.online = 1 AND d.missed = 0 AND (? IS NULL OR d.id = ?)"
        " AND (d.pending_ports IS NOT NULL OR d.pending_vuln = 1)"
        " AND NOT EXISTS (SELECT 1 FROM scans s WHERE s.device_id = d.id AND s.status IN ('queued', 'running'))",
        (device_id, device_id),
    ).fetchall()
    for row in rows:
        # The mode may have changed since the scan became due.
        if row["pending_ports"]:
            if row["scan_mode"] != "discovery":
                enqueue(c, row["id"], row["pending_ports"], "schedule" if row["last_port_scan"] else "new device", now)
            c.execute("UPDATE devices SET pending_ports = NULL WHERE id = ?", (row["id"],))
        else:
            if row["scan_mode"] == "full":
                enqueue(c, row["id"], "vuln", "schedule", now)
            c.execute("UPDATE devices SET pending_vuln = 0 WHERE id = ?", (row["id"],))


def set_scan_mode(c: sqlite3.Connection, device_id: int, mode: str) -> None:
    c.execute("UPDATE devices SET scan_mode = ?, fragile_ack = 1 WHERE id = ?", (mode, device_id))
    blocked = {"full": (), "ports": ("vuln",), "discovery": ("standard", "deep", "vuln")}[mode]
    for profile in blocked:
        c.execute(
            "UPDATE scans SET status = 'cancelled', summary = 'Device excluded'"
            " WHERE device_id = ? AND profile = ? AND status = 'queued'",
            (device_id, profile),
        )


# --- Your edits ------------------------------------------------------------------------


def mark_known(c: sqlite3.Connection, device_id: int) -> None:
    c.execute("UPDATE devices SET known = 1 WHERE id = ?", (device_id,))
    c.execute("UPDATE events SET needs_review = 0 WHERE device_id = ? AND kind = 'device_new'", (device_id,))
    if not c.execute("SELECT 1 FROM devices WHERE known = 0").fetchone():
        c.execute("UPDATE events SET needs_review = 0 WHERE kind = 'baseline'")


def _has_active_scan(c: sqlite3.Connection, device_id: int) -> bool:
    row = c.execute("SELECT 1 FROM scans WHERE device_id = ? AND status = 'running'", (device_id,)).fetchone()
    return row is not None


def delete_device(c: sqlite3.Connection, device_id: int) -> None:
    if _has_active_scan(c, device_id):
        raise ValueError("A scan of this device is running. Stop it or wait for it to finish, then try again.")
    c.execute("DELETE FROM devices WHERE id = ?", (device_id,))


def merge_devices(c: sqlite3.Connection, source_id: int, target_id: int, now: int) -> None:
    """Fold `source` into `target`, for one physical device that showed up under two MACs."""
    source = c.execute("SELECT * FROM device_view WHERE id = ?", (source_id,)).fetchone()
    target = c.execute("SELECT * FROM device_view WHERE id = ?", (target_id,)).fetchone()
    if not source or not target or source_id == target_id:
        raise ValueError("Pick a different device to merge into.")
    if _has_active_scan(c, source_id) or _has_active_scan(c, target_id):
        raise ValueError("A scan of one of these devices is running. Try again when it has finished.")

    ids = (target_id, source_id)
    c.execute("UPDATE macs SET device_id = ? WHERE device_id = ?", ids)
    c.execute(
        "INSERT INTO addresses (device_id, ip, first_seen, last_seen)"
        " SELECT ?, ip, first_seen, last_seen FROM addresses WHERE device_id = ?"
        " ON CONFLICT (device_id, ip) DO UPDATE SET first_seen = MIN(first_seen, excluded.first_seen),"
        " last_seen = MAX(last_seen, excluded.last_seen)",
        ids,
    )
    # Where both have the same port or finding, the target's copy wins and the source's is
    # deleted with it below.
    c.execute("UPDATE OR IGNORE services SET device_id = ? WHERE device_id = ?", ids)
    c.execute("UPDATE OR IGNORE findings SET device_id = ? WHERE device_id = ?", ids)
    c.execute("UPDATE events SET needs_review = 0 WHERE device_id = ? AND kind = 'device_new'", (source_id,))
    c.execute("UPDATE events SET device_id = ? WHERE device_id = ?", ids)
    c.execute("DELETE FROM scans WHERE device_id = ? AND status = 'queued'", (source_id,))
    c.execute("UPDATE scans SET device_id = ? WHERE device_id = ?", ids)

    def union(column: str) -> str:
        return portsets.compact(portsets.parse(source[column]) | portsets.parse(target[column]))

    seen_last = max(source, target, key=lambda row: row["last_seen"])
    c.execute(
        "UPDATE devices SET first_seen = MIN(first_seen, ?), last_seen = ?, online = ?, missed = ?,"
        " hostname = COALESCE(NULLIF(hostname, ''), ?), vendor = COALESCE(NULLIF(vendor, ''), ?),"
        " covered_tcp = ?, covered_udp = ?, notes = TRIM(notes || char(10) || ?, char(10)) WHERE id = ?",
        (
            source["first_seen"], seen_last["last_seen"], seen_last["online"], seen_last["missed"],
            source["hostname"], source["vendor"], union("covered_tcp"), union("covered_udp"),
            source["notes"], target_id,
        ),
    )  # fmt: skip
    c.execute("DELETE FROM devices WHERE id = ?", (source_id,))
    add_event(c, now, "merged", target_id, f"Merged with {source['label']} ({source['mac'] or source['ip']})")


# --- Housekeeping ----------------------------------------------------------------------


def prune(c: sqlite3.Connection, now: int) -> None:
    c.execute(
        "DELETE FROM scans WHERE finished_at < CASE profile WHEN 'discovery' THEN ? ELSE ? END",
        (now - DISCOVERY_RETENTION, now - SCAN_RETENTION),
    )
    c.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
