import asyncio
import sys
import time
from datetime import datetime

import pytest

from lanmonitor import inventory
from lanmonitor.config import Config
from lanmonitor.db import get_setting, set_setting
from lanmonitor.nmap import Host
from lanmonitor.scheduler import Scheduler, last_occurrence, next_occurrence

SUNDAY = 6
MAC = "00:11:32:00:00:01"


def test_occurrences():
    wednesday = datetime(2026, 1, 7, 12, 0)
    assert last_occurrence(wednesday, "03:00") == datetime(2026, 1, 7, 3, 0)
    assert last_occurrence(wednesday, "13:00") == datetime(2026, 1, 6, 13, 0)
    assert last_occurrence(wednesday, "03:00", SUNDAY) == datetime(2026, 1, 4, 3, 0)
    assert next_occurrence(wednesday, "03:00", SUNDAY) == datetime(2026, 1, 11, 3, 0)
    sunday_before_three = datetime(2026, 1, 11, 2, 59)
    assert last_occurrence(sunday_before_three, "03:00", SUNDAY) == datetime(2026, 1, 4, 3, 0)


def pending(db, now, last_nightly, last_weekly, paused="0"):
    """What becomes due at `now`, for one device that is offline (so nothing is queued)."""
    with db.write() as c:
        inventory.apply_discovery(c, [Host(ip="10.0.0.10", mac=MAC)], 1)
        c.execute("UPDATE devices SET pending_ports = NULL, online = 0")
        set_setting(c, "last_nightly", str(int(last_nightly.timestamp())))
        set_setting(c, "last_weekly", str(int(last_weekly.timestamp())))
        set_setting(c, "paused", paused)
        Scheduler.check_schedule(c, now)
        Scheduler.check_schedule(c, now)  # firing twice must not matter
        row = c.execute("SELECT pending_ports, pending_vuln FROM devices").fetchone()
        return row["pending_ports"], row["pending_vuln"]


def test_weekday_night_is_a_quick_scan(db):
    now = datetime(2026, 1, 7, 3, 1)
    assert pending(db, now, datetime(2026, 1, 6, 3, 0), datetime(2026, 1, 4, 3, 0)) == ("standard", 0)


def test_weekly_night_replaces_the_quick_scan(db):
    now = datetime(2026, 1, 11, 3, 1)
    assert pending(db, now, datetime(2026, 1, 10, 3, 0), datetime(2026, 1, 4, 3, 0)) == ("deep", 1)


def test_nothing_before_the_hour_or_while_paused(db):
    yesterday, sunday = datetime(2026, 1, 6, 3, 0), datetime(2026, 1, 4, 3, 0)
    assert pending(db, datetime(2026, 1, 7, 2, 59), yesterday, sunday) == (None, 0)
    assert pending(db, datetime(2026, 1, 7, 3, 1), yesterday, sunday, paused="1") == (None, 0)


def test_weekly_scan_missed_while_switched_off_is_caught_up(db):
    now = datetime(2026, 1, 12, 9, 0)
    assert pending(db, now, datetime(2026, 1, 9, 3, 0), datetime(2026, 1, 4, 3, 0)) == ("deep", 1)


# --- Running scans, with a stand-in for nmap -------------------------------------------

FAKE = """#!{python}
import os, sys, time
args = sys.argv
ports = '<port protocol="tcp" portid="80"><state state="open"/><service name="http" method="probed"/></port>'
if "-sV" in args:
    time.sleep({delay})
online = {answers} and not os.path.exists({crashed!r})
up = '<host><status state="up" reason="arp-response"/><address addr="10.0.0.10" addrtype="ipv4"/>' \\
     '<address addr="{mac}" addrtype="mac"/><ports>' + (ports if "-sV" in args else "") + "</ports></host>"
print('<nmaprun><scaninfo protocol="tcp" services="80"/>' + (up if online else "") +
      '<runstats><finished exit="success"/></runstats></nmaprun>')
"""


@pytest.fixture
def run(db, tmp_path):
    """run(profile, during=...) queues one scan, runs the scheduler until it ends, returns its row."""

    def _run(profile="standard", *, delay=0, mac=MAC, answers=True, cause="manual", during=None, seconds=8):
        binary = tmp_path / "nmap"
        binary.write_text(
            FAKE.format(python=sys.executable, delay=delay, mac=mac, answers=answers, crashed=str(tmp_path / "crashed"))
        )
        binary.chmod(0o755)
        with db.write() as c:
            # Paused, so that discovery stays out of the way.
            set_setting(c, "paused", "1" if cause == "manual" else "0")
            inventory.apply_discovery(c, [Host(ip="10.0.0.10", mac=MAC)], int(time.time()))
            c.execute("UPDATE devices SET pending_ports = NULL")
            inventory.enqueue(c, 1, profile, cause, 1)

        def scan():
            with db.read() as c:
                return dict(c.execute("SELECT * FROM scans WHERE profile = ?", (profile,)).fetchone())

        async def main():
            scheduler = Scheduler(Config(data_dir=tmp_path, nmap=str(binary)), db)
            await scheduler.start()
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline and scan()["status"] in ("queued", "running"):
                if during and scan()["status"] == "running":
                    await asyncio.sleep(0.2)
                    if during(scheduler, scan()["id"]) == "stop":
                        break
                await asyncio.sleep(0.05)
            await scheduler.stop()

        asyncio.run(main())
        return scan()

    return _run


def test_scan_is_run_and_recorded(run, db):
    assert (run()["status"], run()["summary"]) == ("done", "1 open port")


def test_scan_of_an_address_now_held_by_another_device(run, db):
    assert run(mac="AA:AA:AA:AA:AA:AA")["status"] == "offline"
    with db.read() as c:
        assert not c.execute("SELECT * FROM services").fetchall()


def test_scheduled_scan_of_a_sleeping_device_stays_owed(run, db):
    assert run("deep", answers=False, cause="schedule")["status"] == "offline"
    with db.read() as c:
        assert c.execute("SELECT pending_ports FROM devices").fetchone()[0] == "deep"


def test_stop_button(run):
    started = time.monotonic()
    scan = run(delay=30, during=lambda scheduler, scan_id: scheduler.cancel(scan_id))
    assert (scan["status"], scan["summary"]) == ("cancelled", "Stopped by you")
    assert time.monotonic() - started < 8


@pytest.mark.parametrize(("private", "events", "owed"), [(0, 1, 0), (1, 0, 1)])
def test_device_that_goes_silent_mid_scan(run, db, tmp_path, monkeypatch, private, events, owed):
    """A crash is reported and not retried. A sleeping phone is the other way round."""
    monkeypatch.setattr("lanmonitor.scheduler.PROBE_SECONDS", 0.05)

    def crash(*_):
        with db.write() as c:
            c.execute("UPDATE devices SET private_mac = ?", (private,))
        (tmp_path / "crashed").touch()

    with db.write() as c:
        inventory.apply_discovery(c, [Host(ip="10.0.0.10", mac=MAC)], 1)
        c.execute("INSERT INTO services (device_id, proto, port, first_seen, last_seen) VALUES (1, 'tcp', 80, 1, 1)")
    started = time.monotonic()
    scan = run("vuln", delay=30, cause="schedule", during=crash)
    assert (scan["status"], scan["summary"]) == ("offline", "The device stopped answering during the scan")
    assert time.monotonic() - started < 8
    with db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM events WHERE kind = 'scan_knockout'").fetchone()[0] == events
        assert c.execute("SELECT pending_vuln FROM devices").fetchone()[0] == owed


def test_shutdown_leaves_the_scan_to_be_resumed(run, db, tmp_path):
    assert run(delay=30, during=lambda *_: "stop")["status"] == "running"

    async def restart():
        scheduler = Scheduler(Config(data_dir=tmp_path, nmap="/nonexistent", parallel_scans=0), db)
        await scheduler.start()
        await scheduler.stop()

    asyncio.run(restart())
    with db.read() as c:
        assert c.execute("SELECT status FROM scans WHERE profile = 'standard'").fetchone()[0] == "queued"
        assert int(get_setting(c, "last_nightly")) > 0
