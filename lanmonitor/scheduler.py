"""Decides when to scan, runs the scans and hands the results to `inventory`."""

import asyncio
import contextlib
import ipaddress
import logging
import shlex
import socket
import time
import zlib
from collections.abc import Coroutine
from datetime import datetime, timedelta

from . import inventory, network, nmap
from .config import Config
from .db import Database, get_setting, set_setting

log = logging.getLogger("lanmonitor")

# Manual scans jump the queue; a device never seen before beats routine work.
CAUSE_ORDER = "CASE cause WHEN 'manual' THEN 0 WHEN 'new device' THEN 1 ELSE 2 END"
TIMEOUT = {"discovery": 15 * 60, "standard": 30 * 60, "deep": 45 * 60, "vuln": 60 * 60}


# While a heavy scan runs, check this often that the device is still there.
PROBE_SECONDS = 15


class DeviceOffline(Exception):
    """It never answered."""


class DeviceWentSilent(Exception):
    """It answered at first."""


def pack_output(documents: list[bytes]) -> bytes:
    return zlib.compress(b"\0".join(documents))


def unpack_output(blob: bytes) -> list[bytes]:
    return zlib.decompress(blob).split(b"\0")


def last_occurrence(now: datetime, clock: str, weekday: int | None = None) -> datetime:
    """The most recent moment it was `clock` (on `weekday`, if given), up to and including now."""
    hour, minute = map(int, clock.split(":"))
    moment = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if moment > now:
        moment -= timedelta(days=1)
    if weekday is not None:
        moment -= timedelta(days=(moment.weekday() - weekday) % 7)
    return moment


def next_occurrence(now: datetime, clock: str, weekday: int | None = None) -> datetime:
    return last_occurrence(now, clock, weekday) + timedelta(days=1 if weekday is None else 7)


class Scheduler:
    def __init__(self, config: Config, db: Database):
        self.config = config
        self.db = db
        self._loop: asyncio.AbstractEventLoop | None = None
        self._loops: list[asyncio.Task] = []
        self._running: dict[int, asyncio.Task] = {}
        self._cancelled: set[int] = set()
        self._discover_now = asyncio.Event()

    # --- Lifecycle, and calls from web request threads ---

    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        with self.db.write() as c:
            # Device scans cut short by a restart start over. Discovery is about to run anyway.
            c.execute("DELETE FROM scans WHERE status = 'running' AND profile = 'discovery'")
            c.execute("UPDATE scans SET status = 'queued', started_at = NULL WHERE status = 'running'")
            now = str(int(time.time()))
            for key in ("last_nightly", "last_weekly"):
                if not get_setting(c, key):
                    set_setting(c, key, now)
        self._loops = [
            asyncio.create_task(self._forever(self._discovery_loop)),
            asyncio.create_task(self._forever(self._schedule_loop)),
            asyncio.create_task(self._forever(self._queue_loop)),
        ]

    async def stop(self) -> None:
        tasks = [*self._loops, *self._running.values()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    def discover_soon(self) -> None:
        self._loop.call_soon_threadsafe(self._discover_now.set)

    def cancel(self, scan_id: int) -> None:
        self._loop.call_soon_threadsafe(self._cancel, scan_id)

    def _cancel(self, scan_id: int) -> None:
        if task := self._running.get(scan_id):
            self._cancelled.add(scan_id)
            task.cancel()

    async def _forever(self, loop) -> None:
        """A bug or a full disk should cost one iteration, not end monitoring until a restart."""
        while True:
            try:
                await loop()
            except Exception:
                log.exception("Background loop failed; retrying in 30 seconds")
                await asyncio.sleep(30)

    # --- Discovery ---

    async def _discovery_loop(self) -> None:
        while True:
            asked = self._discover_now.is_set()
            self._discover_now.clear()
            with self.db.read() as c:
                paused = get_setting(c, "paused") == "1"
                interval = int(get_setting(c, "discovery_minutes")) * 60
            if asked or not paused:
                await self._discover("manual" if asked else "schedule")
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._discover_now.wait(), interval)

    async def _discover(self, cause: str) -> None:
        now = int(time.time())
        with self.db.write() as c:
            subnets = get_setting(c, "subnets").split() or network.detect_subnets()
            args = nmap.discovery_args(subnets)
            scan_id = c.execute(
                "INSERT INTO scans (profile, cause, status, queued_at, started_at, command)"
                " VALUES ('discovery', ?, 'running', ?, ?, ?)",
                (cause, now, now, self._command(args)),
            ).lastrowid
        try:
            if not subnets:
                raise nmap.NmapError("No local subnet found. Enter one on the Settings page.")
            for subnet in subnets:
                if ipaddress.ip_network(subnet).num_addresses > network.MAX_HOSTS:
                    raise nmap.NmapError(f"{subnet} is too large to scan. Enter a smaller one on the Settings page.")
            result = nmap.parse(await nmap.run(self.config.nmap, args, TIMEOUT["discovery"]))
        except nmap.NmapError as error:
            log.warning("Discovery failed: %s", error)
            self._finish(scan_id, "failed", str(error))
            return
        names = await network.hostnames([host.ip for host in result.hosts])
        for host in result.hosts:
            host.hostname = names.get(host.ip, "")
            if host.is_self:
                host.mac = network.own_mac(host.ip) or ""
                host.hostname = host.hostname or socket.gethostname()
        with self.db.write() as c:
            now = int(time.time())
            summary = inventory.apply_discovery(c, result.hosts, now)
            inventory.start_owed_scans(c, now)
            inventory.prune(c, now)
        self._finish(scan_id, "done", summary)

    # --- Nightly and weekly schedule ---

    async def _schedule_loop(self) -> None:
        while True:
            with self.db.write() as c:
                self.check_schedule(c, datetime.now())
            await asyncio.sleep(20)

    @staticmethod
    def check_schedule(c, now: datetime) -> None:
        """Note scans that became due, including ones missed while the app was not running."""
        if get_setting(c, "paused") == "1":
            return
        clock = get_setting(c, "nightly_time")
        weekday = int(get_setting(c, "weekly_day"))
        weekly_due = last_occurrence(now, clock, weekday).timestamp() > int(get_setting(c, "last_weekly"))
        nightly_due = last_occurrence(now, clock).timestamp() > int(get_setting(c, "last_nightly"))
        if not (weekly_due or nightly_due):
            return
        timestamp = int(now.timestamp())
        if weekly_due:
            set_setting(c, "last_weekly", str(timestamp))
        set_setting(c, "last_nightly", str(timestamp))
        inventory.owe_scans(c, weekly=weekly_due, vuln=get_setting(c, "vuln_enabled") == "1")
        inventory.start_owed_scans(c, timestamp)

    # --- Device scans ---

    async def _queue_loop(self) -> None:
        while True:
            while len(self._running) < self.config.parallel_scans and (scan := self._claim()):
                task = asyncio.create_task(self._run_scan(scan))
                self._running[scan["id"]] = task
                task.add_done_callback(lambda _, scan_id=scan["id"]: self._running.pop(scan_id, None))
            await asyncio.sleep(1)

    def _claim(self):
        """Take the next queued scan, never two at once for the same device."""
        with self.db.read() as c:
            if not c.execute("SELECT 1 FROM scans WHERE status = 'queued' LIMIT 1").fetchone():
                return None
        with self.db.write() as c:
            only_manual = "AND cause = 'manual'" if get_setting(c, "paused") == "1" else ""
            scan = c.execute(
                f"SELECT * FROM scans WHERE status = 'queued' {only_manual} AND device_id NOT IN"
                f" (SELECT device_id FROM scans WHERE status = 'running' AND device_id IS NOT NULL)"
                f" ORDER BY {CAUSE_ORDER}, id LIMIT 1"
            ).fetchone()
            if scan:
                c.execute(
                    "UPDATE scans SET status = 'running', started_at = ? WHERE id = ?",
                    (int(time.time()), scan["id"]),
                )
            return scan

    async def _run_scan(self, scan) -> None:
        scan_id, device_id, profile = scan["id"], scan["device_id"], scan["profile"]
        try:
            with self.db.read() as c:
                ips = inventory.current_ips(c, device_id)
            if profile == "vuln":
                work = self._vuln_scan(scan_id, device_id, ips)
            else:
                work = self._port_scan(scan_id, device_id, profile, ips)
            if profile == "standard":
                summary = await work
            else:
                summary = await self._while_answering(ips, work)
            self._finish(scan_id, "done", summary)
            with self.db.write() as c:
                inventory.start_owed_scans(c, int(time.time()), device_id)
        except DeviceOffline:
            self._finish(scan_id, "offline", "The device did not answer")
            if scan["cause"] != "manual":
                self._owe_again(device_id, profile)
        except DeviceWentSilent:
            self._finish(scan_id, "offline", "The device stopped answering during the scan")
            self._went_silent(scan)
        except nmap.NmapError as error:
            self._finish(scan_id, "failed", str(error))
        except asyncio.CancelledError:
            # Stopped by you, or by a shutdown, in which case it stays "running" and is
            # picked up again on the next start.
            if scan_id in self._cancelled:
                self._cancelled.discard(scan_id)
                self._finish(scan_id, "cancelled", "Stopped by you")
        except Exception:
            log.exception("Scan %s failed", scan_id)
            self._finish(scan_id, "failed", "Internal error; see the application log")

    async def _while_answering(self, ips: list[str], work: Coroutine) -> str:
        """Run a heavy scan, but stop it when the device goes silent.

        Nmap itself would keep probing a crashed device until every script has timed out,
        which takes most of an hour.
        """
        scan = asyncio.create_task(work)
        watch = asyncio.create_task(self._until_silent(ips))
        try:
            await asyncio.wait({scan, watch}, return_when=asyncio.FIRST_COMPLETED)
            if not scan.done():
                raise DeviceWentSilent
            summary = scan.result()
            # The last probe may have been the fatal one.
            if not await self._answers(ips) and not await self._answers(ips, wait=PROBE_SECONDS):
                raise DeviceWentSilent
            return summary
        finally:
            scan.cancel()
            watch.cancel()
            await asyncio.gather(scan, watch, return_exceptions=True)

    async def _until_silent(self, ips: list[str]) -> None:
        misses = 0
        while misses < 3:
            misses = 0 if await self._answers(ips, wait=PROBE_SECONDS) else misses + 1

    async def _answers(self, ips: list[str], wait: float = 0) -> bool:
        await asyncio.sleep(wait)
        try:
            return bool(nmap.parse(await nmap.run(self.config.nmap, nmap.presence_args(ips), 60)).hosts)
        except nmap.NmapError:
            return True  # our problem, not the device's

    def _went_silent(self, scan) -> None:
        device_id, profile = scan["device_id"], scan["profile"]
        with self.db.read() as c:
            device = c.execute("SELECT private_mac FROM devices WHERE id = ?", (device_id,)).fetchone()
        if not device:
            return
        if device["private_mac"]:
            # A phone that fell asleep. That says nothing about the scan, so try again later.
            if scan["cause"] != "manual":
                self._owe_again(device_id, profile)
            return
        # Not owed again: if the scan did crash it, retrying on every reboot would be a crash loop.
        what = "a vulnerability scan" if profile == "vuln" else "a full port scan"
        with self.db.write() as c:
            inventory.add_event(
                c, int(time.time()), "scan_knockout", device_id,
                f"Stopped answering during {what}. It may be a coincidence, or the scan may have crashed it.",
                review=True, severity="high",
            )  # fmt: skip

    async def _port_scan(self, scan_id: int, device_id: int, profile: str, ips: list[str]) -> str:
        result = await self._scan(scan_id, device_id, nmap.port_scan_commands(profile, ips), profile)
        with self.db.read() as c:
            missing = inventory.missing_ports(c, device_id, result)
        closed = set()
        if missing:
            xml = await nmap.run(self.config.nmap, nmap.verify_args(missing, ips), 10 * 60)
            closed = inventory.confirmed_closed(missing, nmap.parse(xml))
        with self.db.write() as c:
            return inventory.apply_port_scan(c, device_id, profile, result, closed, int(time.time()))

    async def _vuln_scan(self, scan_id: int, device_id: int, ips: list[str]) -> str:
        with self.db.read() as c:
            rows = c.execute("SELECT proto, port FROM services WHERE device_id = ? AND is_open = 1", (device_id,))
            ports = {(row["proto"], row["port"]) for row in rows}
        if ports:
            command = nmap.vuln_args(self.config.vuln_scripts, ports, ips)
            result = await self._scan(scan_id, device_id, [command], "vuln")
        else:
            result = nmap.Result([], set())
        with self.db.write() as c:
            summary = inventory.apply_vuln_scan(c, device_id, result, int(time.time()))
        return summary if ports else "Nothing to probe: no open ports known"

    async def _scan(self, scan_id: int, device_id: int, commands: list[list[str]], profile: str) -> nmap.Result:
        with self.db.write() as c:
            shown = "\n".join(self._command(args) for args in commands)
            c.execute("UPDATE scans SET command = ? WHERE id = ?", (shown, scan_id))
        output, results = [], []
        for args in commands:
            output.append(await nmap.run(self.config.nmap, args, TIMEOUT[profile]))
            with self.db.write() as c:
                c.execute("UPDATE scans SET output = ? WHERE id = ?", (pack_output(output), scan_id))
            with self.db.read() as c:
                result = inventory.only_this_device(c, device_id, nmap.parse(output[-1]))
            if not result.hosts:
                raise DeviceOffline
            if any(host.timed_out for host in result.hosts):
                raise nmap.NmapError("The device answered too slowly, so the scan was abandoned")
            results.append(result)
        return nmap.combine(results)

    def _owe_again(self, device_id: int, profile: str) -> None:
        with self.db.write() as c:
            if profile == "vuln":
                c.execute("UPDATE devices SET pending_vuln = 1 WHERE id = ?", (device_id,))
            else:
                c.execute(
                    "UPDATE devices SET pending_ports = ? WHERE id = ? AND pending_ports IS NOT 'deep'",
                    (profile, device_id),
                )

    # --- Shared ---

    def _command(self, args: list[str]) -> str:
        return shlex.join(["nmap", "--privileged", *args])

    def _finish(self, scan_id: int, status: str, summary: str) -> None:
        """Record the outcome. The first one wins: trouble in a follow-up check changes nothing."""
        with self.db.write() as c:
            c.execute(
                "UPDATE scans SET status = ?, summary = ?, finished_at = ? WHERE id = ? AND status = 'running'",
                (status, summary, int(time.time()), scan_id),
            )
