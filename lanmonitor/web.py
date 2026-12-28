"""The web front end."""

import logging
import re
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import auth, inventory, network, nmap, queries
from .config import Config
from .db import Database, get_setting, set_setting
from .scheduler import Scheduler, unpack_output

HERE = Path(__file__).parent
PUBLIC = ("/login", "/setup", "/healthz")
KINDS = (
    "Computer", "Phone or tablet", "Server or NAS", "Network gear", "Printer", "Camera",
    "TV or media", "Smart home", "Game console", "Other",
)  # fmt: skip
WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
PROFILES = {"discovery": "Discovery", "standard": "Quick scan", "deep": "Full scan", "vuln": "Vulnerability scan"}
SCAN_MODES = {"full": "Everything", "ports": "Ports only, no vulnerability scripts", "discovery": "Presence only"}
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    # Not "no-referrer": browsers would then send "Origin: null" and same_origin() would refuse every form.
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}

Text = Annotated[str, Form()]
log = logging.getLogger("lanmonitor")


def ago(timestamp: float | None) -> str:
    if not timestamp:
        return "never"
    seconds = time.time() - timestamp
    if seconds < 60:
        return "just now"
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            number = int(seconds // size)
            return f"{number} {unit}{'' if number == 1 else 's'} ago"
    return "just now"


def moment(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M")


def upcoming(timestamp: float) -> str:
    when = datetime.fromtimestamp(timestamp)
    days = (when.date() - datetime.now().date()).days
    day = {0: "today", 1: "tomorrow"}.get(days, WEEKDAYS[when.weekday()])
    return f"{day} at {when:%H:%M}"


def duration(scan) -> str:
    if not scan["started_at"]:
        return ""
    seconds = int((scan["finished_at"] or time.time()) - scan["started_at"])
    return f"{seconds}s" if seconds < 60 else f"{seconds // 60}m {seconds % 60:02d}s"


def web_url(service, ip: str) -> str | None:
    if service["proto"] != "tcp" or not service["name"].startswith("http"):
        return None
    scheme = "https" if service["tunnel"] == "ssl" or service["name"].startswith("https") else "http"
    return f"{scheme}://{ip}:{service['port']}/"


def create_app(config: Config, run_scheduler: bool = True) -> FastAPI:
    db = Database(config.db_path)
    scheduler = Scheduler(config, db)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        with db.write() as c:
            code = auth.ensure_setup_code(c)
        if code:
            log.warning("No password set yet. Open the web page and enter this setup code: %s", code)
        if run_scheduler:
            await scheduler.start()
        yield
        if run_scheduler:
            await scheduler.stop()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.db = db
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.trim_blocks = templates.env.lstrip_blocks = True
    templates.env.filters.update(ago=ago, moment=moment, upcoming=upcoming)
    templates.env.globals.update(
        duration=duration, web_url=web_url, KINDS=KINDS, WEEKDAYS=WEEKDAYS, PROFILES=PROFILES, SCAN_MODES=SCAN_MODES
    )

    # --- Gatekeeping and helpers ---

    @app.middleware("http")
    async def gate(request: Request, call_next) -> Response:
        response = await _gate(request, call_next)
        for name, value in HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    async def _gate(request: Request, call_next) -> Response:
        path = request.url.path
        if request.method not in ("GET", "HEAD") and not auth.same_origin(request):
            return PlainTextResponse("Refused: this request came from another site.", 403)
        if path in PUBLIC or path.startswith("/static/"):
            response = await call_next(request)
            if path.startswith("/static/"):
                response.headers["Cache-Control"] = "no-cache"
            return response
        with db.read() as c:
            signed_in = auth.is_valid(c, request.cookies.get(auth.COOKIE))
        if signed_in:
            return await call_next(request)
        if "hx-request" in request.headers:
            return Response(status_code=401, headers={"HX-Redirect": "/login"})
        return RedirectResponse("/login", 303)

    def page(request: Request, template: str, status_code: int = 200, **context) -> HTMLResponse:
        with db.read() as c:
            context |= {"status": queries.status(c), "review_count": queries.review_count(c)}
        return templates.TemplateResponse(request, template, context, status_code=status_code)

    def back(request: Request, fallback: str = "/") -> RedirectResponse:
        """Return to the page the form was on. Only its path is used, so this cannot leave the site."""
        match = re.match(r"https?://[^/]+(/[^/\\].*|/)$", request.headers.get("referer", ""))
        return RedirectResponse(match.group(1) if match else fallback, 303)

    def sign_in(request: Request) -> RedirectResponse:
        with db.write() as c:
            token = auth.start_session(c)
        response = RedirectResponse("/", 303)
        response.set_cookie(
            auth.COOKIE, token, max_age=auth.SESSION_SECONDS, httponly=True, samesite="lax",
            secure=request.url.scheme == "https",
        )  # fmt: skip
        return response

    # --- Signing in ---

    @app.get("/healthz")
    def healthz() -> PlainTextResponse:
        """Unhealthy when discovery has stopped happening, not merely when a scan failed."""
        with db.read() as c:
            limit = max(3 * 60 * int(get_setting(c, "discovery_minutes")), 1800)
            last = c.execute("SELECT MAX(started_at) FROM scans WHERE profile = 'discovery'").fetchone()[0]
            stalled = get_setting(c, "paused") != "1" and last is not None and time.time() - last > limit
        return PlainTextResponse("discovery has stalled" if stalled else "ok", 503 if stalled else 200)

    @app.get("/login")
    def login_form(request: Request) -> Response:
        with db.read() as c:
            if not get_setting(c, "password"):
                return RedirectResponse("/setup", 303)
        return templates.TemplateResponse(request, "login.html", {"error": None})

    @app.post("/login")
    def login(request: Request, password: Text = "") -> Response:
        client = request.client.host if request.client else ""
        if auth.locked_out(client):
            error = "Too many wrong passwords. Wait a minute, then try again."
            return templates.TemplateResponse(request, "login.html", {"error": error}, status_code=429)
        with db.read() as c:
            stored = get_setting(c, "password")
        if stored and auth.check_password(stored, password):
            return sign_in(request)
        auth.record_failure(client)
        return templates.TemplateResponse(request, "login.html", {"error": "Wrong password."}, status_code=401)

    @app.get("/setup")
    def setup_form(request: Request) -> Response:
        with db.read() as c:
            if get_setting(c, "password"):
                return RedirectResponse("/login", 303)
        return templates.TemplateResponse(request, "setup.html", {"error": None, "minimum": auth.MIN_PASSWORD})

    @app.post("/setup")
    def setup(request: Request, code: Text = "", password: Text = "") -> Response:
        client = request.client.host if request.client else ""
        error = None
        with db.write() as c:
            if get_setting(c, "password"):
                return RedirectResponse("/login", 303)
            if auth.locked_out(client):
                error = "Too many wrong codes. Wait a minute, then try again."
            elif not auth.check_setup_code(c, code):
                auth.record_failure(client)
                error = "That is not the setup code. Look for it in the application log."
            elif len(password) < auth.MIN_PASSWORD:
                error = f"Use at least {auth.MIN_PASSWORD} characters."
            else:
                auth.set_password(c, password)
        if error:
            context = {"error": error, "minimum": auth.MIN_PASSWORD}
            return templates.TemplateResponse(request, "setup.html", context, status_code=400)
        return sign_in(request)

    @app.post("/logout")
    def logout(request: Request) -> Response:
        with db.write() as c:
            auth.end_session(c, request.cookies.get(auth.COOKIE))
        response = RedirectResponse("/login", 303)
        response.delete_cookie(auth.COOKIE)
        return response

    # --- Home ---

    @app.get("/")
    def home(request: Request) -> Response:
        with db.read() as c:
            context = queries.home(c)
        return page(request, "home.html", **context)

    def live(request: Request) -> Response:
        with db.read() as c:
            context = queries.home(c)
        return page(request, "_live.html", partial=True, **context)

    @app.get("/live")
    def live_partial(request: Request) -> Response:
        return live(request)

    @app.get("/status")
    def status_partial(request: Request) -> Response:
        return page(request, "_status.html")

    @app.post("/events/{event_id}/dismiss")
    def dismiss_event(request: Request, event_id: int) -> Response:
        with db.write() as c:
            c.execute("UPDATE events SET needs_review = 0 WHERE id = ?", (event_id,))
        return live(request) if "hx-request" in request.headers else back(request)

    @app.post("/events/dismiss-all")
    def dismiss_all(request: Request, low: Text = "0", up_to: Annotated[int, Form()] = 0) -> Response:
        with db.write() as c:
            # `up_to` is the newest event that was on screen: never dismiss one you have not seen.
            c.execute(
                "UPDATE events SET needs_review = 0 WHERE needs_review = 1 AND low_priority = ? AND id <= ?",
                (low == "1", up_to),
            )
        return live(request) if "hx-request" in request.headers else back(request)

    # --- Devices ---

    @app.get("/devices")
    def devices(request: Request, show: str = "all", q: str = "") -> Response:
        show = show if show in queries.DEVICE_FILTERS else "all"
        with db.read() as c:
            context = queries.devices(c, show, q.strip())
        return page(request, "devices.html", show=show, q=q, **context)

    @app.post("/devices/known")
    def mark_many_known(request: Request, ids: Annotated[list[int] | None, Form()] = None) -> Response:
        with db.write() as c:
            for device_id in ids or []:
                inventory.mark_known(c, device_id)
        return back(request, "/devices")

    def device_page(request: Request, device_id: int, error: str | None = None) -> Response:
        with db.read() as c:
            context = queries.device(c, device_id)
        if context is None:
            raise HTTPException(404)
        return page(request, "device.html", 409 if error else 200, error=error, **context)

    @app.get("/devices/{device_id}")
    def device(request: Request, device_id: int) -> Response:
        return device_page(request, device_id)

    @app.post("/devices/{device_id}")
    def edit_device(
        request: Request, device_id: int, name: Text = "", kind: Text = "", notes: Text = "", scan_mode: Text = "full"
    ) -> Response:
        if kind not in ("", *KINDS) or scan_mode not in SCAN_MODES:
            raise HTTPException(422)
        with db.write() as c:
            c.execute(
                "UPDATE devices SET name = ?, kind = ?, notes = ? WHERE id = ?",
                (name.strip()[:100], kind, notes.strip()[:5000], device_id),
            )
            row = c.execute("SELECT scan_mode FROM devices WHERE id = ?", (device_id,)).fetchone()
            if row and row["scan_mode"] != scan_mode:
                inventory.set_scan_mode(c, device_id, scan_mode)
        return RedirectResponse(f"/devices/{device_id}", 303)

    @app.post("/devices/{device_id}/known")
    def mark_known(request: Request, device_id: int, name: Text = "") -> Response:
        with db.write() as c:
            if name.strip():
                c.execute("UPDATE devices SET name = ? WHERE id = ?", (name.strip()[:100], device_id))
            inventory.mark_known(c, device_id)
        return live(request) if "hx-request" in request.headers else back(request)

    @app.post("/devices/{device_id}/unknown")
    def mark_unknown(request: Request, device_id: int) -> Response:
        with db.write() as c:
            c.execute("UPDATE devices SET known = 0 WHERE id = ?", (device_id,))
        return back(request)

    @app.post("/devices/{device_id}/mode")
    def set_mode(request: Request, device_id: int, mode: Text) -> Response:
        if mode not in SCAN_MODES:
            raise HTTPException(422)
        with db.write() as c:
            inventory.set_scan_mode(c, device_id, mode)
            c.execute("UPDATE events SET needs_review = 0 WHERE device_id = ? AND kind = 'scan_knockout'", (device_id,))
        return live(request) if "hx-request" in request.headers else back(request)

    @app.post("/devices/{device_id}/scan")
    def scan_device(request: Request, device_id: int, profile: Text) -> Response:
        if profile not in ("standard", "deep", "vuln"):
            raise HTTPException(422)
        with db.write() as c:
            row = c.execute("SELECT last_port_scan FROM devices WHERE id = ?", (device_id,)).fetchone()
            if row is None:
                raise HTTPException(404)
            if profile == "vuln" and not row["last_port_scan"]:
                # Vulnerability scripts need to know which ports are open.
                inventory.enqueue(c, device_id, "standard", "manual", int(time.time()))
            inventory.enqueue(c, device_id, profile, "manual", int(time.time()))
        return back(request)

    @app.post("/devices/{device_id}/merge")
    def merge_device(request: Request, device_id: int, target: Annotated[int, Form()]) -> Response:
        try:
            with db.write() as c:
                inventory.merge_devices(c, device_id, target, int(time.time()))
        except ValueError as error:
            return device_page(request, device_id, str(error))
        return RedirectResponse(f"/devices/{target}", 303)

    @app.post("/devices/{device_id}/detach")
    def detach_mac(request: Request, device_id: int, mac: Text) -> Response:
        with db.write() as c:
            count = c.execute("SELECT COUNT(*) FROM macs WHERE device_id = ?", (device_id,)).fetchone()[0]
            if count > 1:
                c.execute("DELETE FROM macs WHERE mac = ? AND device_id = ?", (mac, device_id))
        return back(request)

    @app.post("/devices/{device_id}/delete")
    def delete_device(request: Request, device_id: int) -> Response:
        try:
            with db.write() as c:
                inventory.delete_device(c, device_id)
        except ValueError as error:
            return device_page(request, device_id, str(error))
        return RedirectResponse("/devices", 303)

    # --- Services and risks ---

    @app.get("/services")
    def services(request: Request, q: str = "") -> Response:
        with db.read() as c:
            groups = queries.services_by_port(c, q.strip())
        return page(request, "services.html", groups=groups, q=q)

    @app.get("/risks")
    def risks(request: Request) -> Response:
        with db.read() as c:
            context = queries.findings(c)
        return page(request, "risks.html", **context)

    @app.post("/findings/{finding_id}/dismiss")
    def dismiss_finding(request: Request, finding_id: int, note: Text = "") -> Response:
        with db.write() as c:
            c.execute("UPDATE findings SET dismissed = 1, note = ? WHERE id = ?", (note.strip()[:500], finding_id))
        return back(request, "/risks")

    @app.post("/findings/{finding_id}/restore")
    def restore_finding(request: Request, finding_id: int) -> Response:
        with db.write() as c:
            c.execute("UPDATE findings SET dismissed = 0 WHERE id = ?", (finding_id,))
        return back(request, "/risks")

    # --- Scans ---

    @app.get("/scans")
    def scans(request: Request) -> Response:
        with db.read() as c:
            context = queries.scans(c)
        partial = "hx-request" in request.headers
        return page(request, "_scans.html" if partial else "scans.html", **context)

    @app.get("/scans/{scan_id}")
    def scan(request: Request, scan_id: int) -> Response:
        with db.read() as c:
            row = c.execute(
                "SELECT s.*, d.label FROM scans s LEFT JOIN device_view d ON d.id = s.device_id WHERE s.id = ?",
                (scan_id,),
            ).fetchone()
        if row is None:
            raise HTTPException(404)
        hosts = []
        if row["output"]:
            try:
                hosts = nmap.combine([nmap.parse(xml) for xml in unpack_output(row["output"])]).hosts
            except nmap.NmapError:
                pass  # The scan's own summary already says what went wrong.
        return page(request, "scan.html", scan=row, hosts=hosts)

    @app.post("/scans/discover")
    def discover(request: Request) -> Response:
        scheduler.discover_soon()
        return back(request)

    @app.post("/scans/all")
    def scan_all(request: Request, profile: Text) -> Response:
        modes = {"standard": ("full", "ports"), "deep": ("full", "ports"), "vuln": ("full",)}.get(profile)
        if not modes:
            raise HTTPException(422)
        with db.write() as c:
            for row in c.execute("SELECT id, scan_mode FROM devices WHERE online = 1").fetchall():
                if row["scan_mode"] in modes:
                    inventory.enqueue(c, row["id"], profile, "manual", int(time.time()))
        return back(request, "/scans")

    def _cancel(c, where: str, *args) -> None:
        for row in c.execute(f"SELECT id FROM scans WHERE status = 'running' AND {where}", args).fetchall():
            scheduler.cancel(row["id"])
        c.execute(
            "UPDATE scans SET status = 'cancelled', summary = 'Stopped by you', finished_at = ?"
            f" WHERE status = 'queued' AND {where}",
            (int(time.time()), *args),
        )

    @app.post("/scans/{scan_id}/cancel")
    def cancel_scan(request: Request, scan_id: int) -> Response:
        with db.write() as c:
            _cancel(c, "id = ?", scan_id)
        return back(request, "/scans")

    @app.post("/scans/cancel-all")
    def cancel_all(request: Request) -> Response:
        with db.write() as c:
            _cancel(c, "device_id IS NOT NULL")
        return back(request, "/scans")

    @app.post("/scans/pause")
    def pause(request: Request, paused: Text) -> Response:
        with db.write() as c:
            set_setting(c, "paused", "1" if paused == "1" else "0")
        if paused != "1":
            scheduler.discover_soon()
        return back(request, "/scans")

    # --- Settings ---

    def settings_page(request: Request, error: str | None = None, saved: bool = False, **typed) -> Response:
        names = ("subnets", "discovery_minutes", "nightly_time", "weekly_day", "vuln_enabled")
        with db.read() as c:
            values = {name: get_setting(c, name) for name in names} | typed
        return page(
            request, "settings.html", 400 if error else 200,
            values=values, detected=network.detect_subnets(), minimum=auth.MIN_PASSWORD, error=error, saved=saved,
        )  # fmt: skip

    @app.get("/settings")
    def settings(request: Request, saved: bool = False) -> Response:
        return settings_page(request, saved=saved)

    @app.post("/settings")
    def save_settings(
        request: Request, discovery_minutes: Annotated[int, Form()], nightly_time: Text,
        weekly_day: Annotated[int, Form()], subnets: Text = "", vuln_enabled: Text = "0",
    ) -> Response:  # fmt: skip
        typed = {
            "subnets": subnets, "discovery_minutes": str(discovery_minutes), "nightly_time": nightly_time,
            "weekly_day": str(weekly_day), "vuln_enabled": "1" if vuln_enabled == "1" else "0",
        }  # fmt: skip
        try:
            values = typed | {"subnets": " ".join(network.parse_subnets(subnets))}
            if not 1 <= discovery_minutes <= 1440:
                raise ValueError("Look for devices every 1 to 1440 minutes.")
            if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", nightly_time):
                raise ValueError("Enter the nightly scan time as HH:MM.")
            if weekly_day not in range(7):
                raise ValueError("Pick a day for the weekly scan.")
        except ValueError as error:
            return settings_page(request, error=str(error), **typed)
        with db.write() as c:
            moved = any(get_setting(c, key) != values[key] for key in ("nightly_time", "weekly_day"))
            for key, value in values.items():
                set_setting(c, key, value)
            if moved:
                # Otherwise picking a time that has just passed would start a scan on the spot.
                for key in ("last_nightly", "last_weekly"):
                    set_setting(c, key, str(int(time.time())))
            if values["vuln_enabled"] == "0":
                c.execute("UPDATE devices SET pending_vuln = 0")
        scheduler.discover_soon()
        return RedirectResponse("/settings?saved=1", 303)

    @app.post("/settings/password")
    def change_password(request: Request, current: Text = "", password: Text = "") -> Response:
        client = request.client.host if request.client else ""
        with db.read() as c:
            stored = get_setting(c, "password")
        if auth.locked_out(client):
            return settings_page(request, error="Too many wrong passwords. Wait a minute, then try again.")
        if not auth.check_password(stored, current):
            auth.record_failure(client)
            return settings_page(request, error="The current password is wrong.")
        if len(password) < auth.MIN_PASSWORD:
            return settings_page(request, error=f"Use at least {auth.MIN_PASSWORD} characters.")
        with db.write() as c:
            auth.set_password(c, password)  # signs out every other browser too
        return sign_in(request)

    return app
