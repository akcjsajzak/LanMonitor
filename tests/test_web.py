import re

import pytest
from fastapi.testclient import TestClient

from lanmonitor import auth, inventory
from lanmonitor.config import Config
from lanmonitor.db import get_setting, set_setting
from lanmonitor.nmap import Host, Port, Result
from lanmonitor.web import create_app

HOST = "http://testserver"
PASSWORD = "correct horse"
EVIL = '"><script>alert(1)</script>'


@pytest.fixture
def client(tmp_path):
    auth._failures.clear()
    app = create_app(Config(data_dir=tmp_path), run_scheduler=False)
    with TestClient(app, base_url=HOST, headers={"Origin": HOST}, follow_redirects=False) as client:
        client.db = app.state.db
        yield client


@pytest.fixture
def signed_in(client):
    with client.db.read() as c:
        code = get_setting(c, "setup_code")
    assert client.post("/setup", data={"code": code, "password": PASSWORD}).status_code == 303
    return client


@pytest.fixture
def lan(signed_in):
    """A signed-in client, on a network whose devices try to inject HTML wherever they can."""
    ports = [
        Port("tcp", 80, "open", "http", EVIL, EVIL, probed=True, scripts={"http-title": {"output": EVIL, "data": {}}}),
        Port("tcp", 9100, "open", "jetdirect"),
        Port("tcp", 23, "open", "telnet"),
    ]
    with signed_in.db.write() as c:
        hosts = [Host(ip="10.0.0.10", mac="00:11:32:00:00:01", vendor=EVIL, hostname=EVIL), Host(ip="10.0.0.11")]
        inventory.apply_discovery(c, hosts, 1000)
        inventory.apply_port_scan(
            c, 1, "standard", Result([Host(ip="10.0.0.10", ports=ports)], {("tcp", 80)}), set(), 1001
        )
        inventory.apply_discovery(c, [*hosts, Host(ip="10.0.0.12", mac="A4:CF:12:00:00:05", vendor=EVIL)], 1300)
        inventory.enqueue(c, 1, "deep", "manual", 1301)
        c.execute("INSERT INTO scans (profile, cause, status, queued_at, finished_at, summary)"
                  " VALUES ('discovery', 'schedule', 'failed', 1, 1, ?)", (EVIL,))  # fmt: skip
    return signed_in


PAGES = ["/", "/live", "/status", "/devices", "/devices/1", "/devices/2", "/services", "/risks", "/scans", "/scans/1",
         "/settings", "/devices?show=unknown&q=10.0"]  # fmt: skip


# --- Access ----------------------------------------------------------------------------


def test_every_route_needs_a_session(client):
    """Walks the route table, so a page added later is covered without touching this test."""
    checked = 0
    for route in client.app.routes:
        path = re.sub(r"\{\w+\}", "1", route.path)
        if path in ("/login", "/setup", "/healthz", "/static"):
            continue
        for method in route.methods - {"HEAD"}:
            response = client.request(method, path)
            assert (response.status_code, response.headers["location"]) == (303, "/login"), (method, path)
            checked += 1
    assert checked > 25


def test_background_refresh_after_expiry_goes_to_login(client):
    response = client.get("/live", headers={"HX-Request": "true"})
    assert (response.status_code, response.headers["hx-redirect"]) == (401, "/login")


def test_setup_needs_the_code_and_works_once(client):
    assert client.get("/login").headers["location"] == "/setup"
    assert client.post("/setup", data={"code": "wrong", "password": PASSWORD}).status_code == 400
    with client.db.read() as c:
        code = get_setting(c, "setup_code")
    assert client.post("/setup", data={"code": code, "password": "short"}).status_code == 400
    assert client.post("/setup", data={"code": code, "password": PASSWORD}).status_code == 303
    assert client.get("/").status_code == 200
    client.cookies.clear()
    response = client.post("/setup", data={"code": code, "password": "attacker password"})
    assert response.headers["location"] == "/login"
    assert client.get("/").status_code == 303


def test_login_logout_and_lockout(signed_in):
    signed_in.post("/logout")
    signed_in.cookies.clear()
    assert signed_in.post("/login", data={"password": PASSWORD}).status_code == 303
    assert signed_in.get("/").status_code == 200
    old = signed_in.cookies[auth.COOKIE]
    signed_in.post("/logout")
    signed_in.cookies.clear()
    signed_in.cookies.set(auth.COOKIE, old)
    assert signed_in.get("/").status_code == 303
    for _ in range(auth.MAX_FAILURES):
        assert signed_in.post("/login", data={"password": "nope"}).status_code == 401
    assert signed_in.post("/login", data={"password": PASSWORD}).status_code == 429


@pytest.mark.parametrize("origin", [None, "null", "http://evil.example", "http://testserver.evil.example"])
def test_posts_from_other_sites_are_refused(signed_in, origin):
    signed_in.headers.pop("Origin")
    response = signed_in.post("/scans/all", data={"profile": "vuln"}, headers={"Origin": origin} if origin else {})
    assert response.status_code == 403


def test_changing_the_password_signs_out_other_browsers(signed_in):
    old = signed_in.cookies[auth.COOKIE]
    data = {"current": PASSWORD, "password": "another password"}
    assert signed_in.post("/settings/password", data=data | {"current": "wrong"}).status_code == 400
    assert signed_in.post("/settings/password", data=data).status_code == 303
    assert signed_in.get("/").status_code == 200
    signed_in.cookies.clear()
    signed_in.cookies.set(auth.COOKIE, old)
    assert signed_in.get("/").status_code == 303


# --- Pages -----------------------------------------------------------------------------


@pytest.mark.parametrize("path", PAGES)
def test_pages_render_and_escape_what_devices_say(lan, path):
    response = lan.get(path)
    assert response.status_code == 200
    assert "<script>alert" not in response.text
    # The content security policy blocks these, so any left in a template would be broken.
    assert not re.search(r"\sstyle=|\son\w+=|javascript:", response.text)
    assert response.headers["content-security-policy"].startswith("default-src 'self'")


@pytest.mark.parametrize("path", PAGES)
def test_pages_render_before_anything_was_found(signed_in, path):
    missing = path in ("/devices/1", "/devices/2", "/scans/1")
    assert signed_in.get(path).status_code == (404 if missing else 200)


def test_home_offers_to_exclude_fragile_devices_until_decided(lan):
    assert "looks like a printer" in lan.get("/").text
    lan.post("/devices/1/mode", data={"mode": "full"})
    assert "looks like a printer" not in lan.get("/").text


def test_triage_from_the_home_page(lan):
    response = lan.post("/devices/3/known", data={"name": "Heat pump"}, headers={"HX-Request": "true"})
    assert response.status_code == 200 and 'id="live"' in response.text
    with lan.db.read() as c:
        row = c.execute("SELECT name, known FROM devices WHERE id = 3").fetchone()
        assert tuple(row) == ("Heat pump", 1)
        assert not c.execute("SELECT 1 FROM events WHERE kind = 'device_new' AND needs_review = 1").fetchone()


def test_dismiss_all_spares_events_that_arrived_since_the_page_loaded(lan):
    with lan.db.write() as c:
        shown = c.execute("SELECT MAX(id) FROM events").fetchone()[0]
        inventory.add_event(c, 2000, "port_opened", 1, "Port 4444/tcp opened", review=True)
    lan.post("/events/dismiss-all", data={"low": "0", "up_to": shown})
    with lan.db.read() as c:
        assert [r["summary"] for r in c.execute("SELECT * FROM events WHERE needs_review = 1")] == [
            "Port 4444/tcp opened"
        ]


def test_return_address_cannot_leave_the_site(lan):
    for referer, expected in (
        ("http://testserver/devices?show=unknown", "/devices?show=unknown"),
        ("http://testserver//evil.example/", "/devices"),
        ("http://testserver/\\evil.example/", "/devices"),
        ("", "/devices"),
    ):
        assert lan.post("/devices/known", headers={"Referer": referer}).headers["location"] == expected


def test_scan_requests(lan):
    assert lan.post("/devices/2/scan", data={"profile": "--script=evil"}).status_code == 422
    lan.post("/devices/2/scan", data={"profile": "vuln"})
    with lan.db.read() as c:
        rows = c.execute("SELECT profile FROM scans WHERE device_id = 2 AND status = 'queued' ORDER BY id")
        assert [r["profile"] for r in rows] == ["standard", "vuln"]  # never port-scanned, so that goes first


def test_scan_all_respects_exclusions(lan):
    lan.post("/devices/1/mode", data={"mode": "ports"})
    lan.post("/scans/all", data={"profile": "vuln"})
    with lan.db.read() as c:
        rows = c.execute("SELECT device_id FROM scans WHERE profile = 'vuln' AND status = 'queued' ORDER BY device_id")
        assert [r["device_id"] for r in rows] == [2, 3]


# --- Settings --------------------------------------------------------------------------

GOOD = {"subnets": "", "discovery_minutes": "5", "nightly_time": "03:00", "weekly_day": "6", "vuln_enabled": "1"}


@pytest.fixture
def no_discovery(monkeypatch):
    monkeypatch.setattr("lanmonitor.scheduler.Scheduler.discover_soon", lambda self: None)


@pytest.mark.parametrize(
    "bad",
    [
        {"subnets": "8.8.8.0/24"},
        {"subnets": "10.0.0.0/8"},
        {"subnets": "--script=evil"},
        {"subnets": "fd00::/64"},
        {"discovery_minutes": "0"},
        {"nightly_time": "25:00"},
        {"weekly_day": "7"},
    ],
)
def test_bad_settings_are_refused(signed_in, no_discovery, bad):
    assert signed_in.post("/settings", data=GOOD | bad).status_code == 400
    with signed_in.db.read() as c:
        assert (get_setting(c, "subnets"), get_setting(c, "discovery_minutes")) == ("", "5")


def test_moving_the_schedule_does_not_start_a_scan_on_the_spot(signed_in, no_discovery):
    with signed_in.db.write() as c:
        set_setting(c, "last_nightly", "1")
    data = GOOD | {"subnets": "192.168.1.7/24, 10.0.0.0/24", "nightly_time": "00:00"}
    assert signed_in.post("/settings", data=data).status_code == 303
    with signed_in.db.read() as c:
        assert get_setting(c, "subnets") == "192.168.1.0/24 10.0.0.0/24"
        assert int(get_setting(c, "last_nightly")) > 1
