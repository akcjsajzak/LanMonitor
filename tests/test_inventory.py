"""The change feed: what is reported and, just as important, what is not."""

import pytest

from lanmonitor import inventory
from lanmonitor.nmap import Host, Port, Result

NAS = "00:11:32:00:00:01"
PHONE = "DA:A1:19:00:00:02"  # locally administered: a randomised address
TOP = {("tcp", p) for p in (21, 22, 23, 80, 443)}
ALL = {("tcp", p) for p in range(1, 65536)} | {("udp", 53), ("udp", 161)}


def host(ip="10.0.0.10", mac=NAS, vendor="Synology", **kwargs):
    return Host(ip=ip, mac=mac, vendor=vendor, **kwargs)


def port(number, name="http", product="", version="", proto="tcp", state="open", probed=True, **kwargs):
    return Port(proto, number, state, name, product, version, probed=probed, **kwargs)


class Lan:
    """Feeds results through the inventory the way the scheduler does."""

    def __init__(self, db):
        self.db = db
        self.now = 1_000_000

    def discover(self, *hosts):
        self.now += 300
        with self.db.write() as c:
            inventory.apply_discovery(c, list(hosts), self.now)

    def scan(self, *ports, covered=TOP, profile="standard", second_look=None, device_id=1):
        self.now += 60
        result = Result([host(ports=list(ports))], covered)
        with self.db.write() as c:
            missing = inventory.missing_ports(c, device_id, result)
            closed = inventory.confirmed_closed(missing, second_look or Result([host()], missing))
            inventory.apply_port_scan(c, device_id, profile, result, closed, self.now)

    def all(self, sql, *args):
        with self.db.read() as c:
            return [dict(row) for row in c.execute(sql, args)]

    def events(self, *kinds):
        rows = self.all("SELECT * FROM events ORDER BY id")
        return [e for e in rows if not kinds or e["kind"] in kinds]

    def review(self):
        return [e["kind"] for e in self.all("SELECT kind FROM events WHERE needs_review = 1 ORDER BY id")]

    def open_ports(self):
        return [s["port"] for s in self.all("SELECT port FROM services WHERE is_open = 1 ORDER BY port")]


@pytest.fixture
def lan(db):
    return Lan(db)


# --- Devices ---------------------------------------------------------------------------


def test_first_scan_is_one_review_item_not_one_per_device(lan):
    lan.discover(host(), host("10.0.0.11", "00:11:32:00:00:09"))
    assert lan.review() == ["baseline"]


def test_new_device_needs_review_and_marking_it_known_settles_that(lan):
    lan.discover(host())
    lan.discover(host(), host("10.0.0.50", "A4:CF:12:00:00:05", "Espressif"))
    assert lan.review() == ["baseline", "device_new"]
    with lan.db.write() as c:
        inventory.mark_known(c, 2)
    assert lan.review() == ["baseline"]
    with lan.db.write() as c:
        inventory.mark_known(c, 1)
    assert lan.review() == []


def test_randomised_mac_is_low_priority_but_a_virtual_nic_is_not(lan):
    lan.discover(host())
    lan.discover(host("10.0.0.30", PHONE, vendor=""), host("10.0.0.31", "52:54:00:00:00:03", "QEMU virtual NIC"))
    assert [(e["device_id"], e["low_priority"]) for e in lan.events("device_new")] == [(2, 1), (3, 0)]


def test_device_keeps_its_identity_when_dhcp_moves_it(lan):
    lan.discover(host("10.0.0.10"))
    lan.discover(host("10.0.0.99"))
    assert len(lan.all("SELECT * FROM devices")) == 1
    assert lan.events("ip_changed")[0]["summary"] == "Address changed from 10.0.0.10 to 10.0.0.99"
    with lan.db.read() as c:
        assert inventory.current_ips(c, 1) == ["10.0.0.99"]


def test_second_address_on_the_same_device_is_not_a_move(lan):
    lan.discover(host("10.0.0.10"))
    lan.discover(host("10.0.0.10"), host("10.0.0.11"))
    assert not lan.events("ip_changed")
    with lan.db.read() as c:
        assert inventory.current_ips(c, 1) == ["10.0.0.10", "10.0.0.11"]


def test_offline_only_after_three_misses(lan):
    lan.discover(host())
    states = []
    for _ in range(3):
        lan.discover()
        states.append(lan.all("SELECT online FROM devices")[0]["online"])
    assert states == [1, 1, 0]


def test_results_from_a_reassigned_address_are_ignored(lan):
    lan.discover(host())
    other = Result([host(mac="A4:CF:12:00:00:05", ports=[port(80)])], TOP)
    with lan.db.read() as c:
        assert inventory.only_this_device(c, 1, other).hosts == []


# --- Ports -----------------------------------------------------------------------------


def test_first_port_scan_is_a_baseline(lan):
    lan.discover(host())
    lan.scan(port(22, "ssh"), port(80))
    assert lan.review() == ["baseline"]
    assert lan.events("ports_baseline")[0]["summary"] == "First port scan: 2 open ports"


def test_port_that_opens_later_needs_review(lan):
    lan.discover(host())
    lan.scan(port(80))
    lan.scan(port(80), port(23, "telnet", probed=False))
    assert "port_opened" in lan.review()
    assert lan.events("port_opened")[0]["summary"] == "Port 23/tcp (telnet) opened"


def test_port_outside_earlier_coverage_was_not_opened_just_never_checked(lan):
    lan.discover(host())
    lan.scan(port(80))
    lan.scan(port(80), port(8123), covered=ALL, profile="deep")
    assert not lan.events("port_opened")
    # From now on 8123 is covered, so a change there is real.
    lan.scan(port(80), covered=ALL, profile="deep")
    lan.scan(port(80), port(8123), covered=ALL, profile="deep")
    assert lan.events("port_opened")[0]["summary"] == "Port 8123/tcp (http) opened again"


def test_quick_scan_does_not_close_ports_it_never_looked_at(lan):
    lan.discover(host())
    lan.scan(port(80), port(8123), covered=ALL, profile="deep")
    lan.scan(port(80))
    assert lan.open_ports() == [80, 8123]


def test_port_closes_only_when_a_second_look_agrees(lan):
    lan.discover(host())
    lan.scan(port(22, "ssh"), port(80))
    lan.scan(port(80), second_look=Result([host(ports=[port(22, state="open")])], set()))
    assert lan.open_ports() == [22, 80]
    lan.scan(port(80), second_look=Result([host(ports=[port(22, state="closed")])], set()))
    assert lan.open_ports() == [80]


def test_device_that_fell_asleep_mid_scan_loses_nothing(lan):
    lan.discover(host())
    lan.scan(port(22, "ssh"))
    lan.scan(second_look=Result([], set()))
    assert lan.open_ports() == [22]


def test_silent_udp_port_is_not_taken_for_closed(lan):
    lan.discover(host())
    lan.scan(port(161, "snmp", proto="udp"), covered=ALL)
    silent = Result([host(ports=[port(161, proto="udp", state="open|filtered")])], set())
    lan.scan(covered=ALL, second_look=silent)
    assert lan.open_ports() == [161]
    lan.scan(covered=ALL, second_look=Result([host(ports=[port(161, proto="udp", state="closed")])], set()))
    assert lan.open_ports() == []


def test_new_high_port_is_low_priority(lan):
    lan.discover(host())
    lan.scan(port(80), covered=ALL)
    lan.scan(port(80), port(49664, "msrpc"), port(8080), covered=ALL)
    assert [(e["summary"], e["low_priority"]) for e in lan.events("port_opened")] == [
        ("Port 8080/tcp (http) opened", 0),
        ("Port 49664/tcp (msrpc) opened", 1),
    ]


# --- Software --------------------------------------------------------------------------


def test_upgrade_is_logged_but_different_software_needs_review(lan):
    lan.discover(host())
    lan.scan(port(22, "ssh", "OpenSSH", "9.6"))
    lan.scan(port(22, "ssh", "OpenSSH", "9.8"))
    assert lan.events("service_updated")[0]["summary"] == "OpenSSH on 22/tcp went from 9.6 to 9.8"
    assert "service_changed" not in lan.review()
    lan.scan(port(22, "ssh", "Dropbear sshd", "2022.83"))
    assert "service_changed" in lan.review()


def test_more_detailed_description_is_not_a_change(lan):
    lan.discover(host())
    for product in ("SNMPv1 server", "SNMPv1 server; net-snmp SNMPv3 server", "SNMPv1 server"):
        lan.scan(port(80, "snmp", product))
    assert not lan.events("service_changed", "service_updated")


def test_vague_answer_does_not_erase_a_known_service(lan):
    lan.discover(host())
    lan.scan(port(80, "http", "nginx", "1.27"))
    lan.scan(port(80, "tcpwrapped"))
    lan.scan(port(80, "http", probed=False))
    service = lan.all("SELECT * FROM services")[0]
    assert (service["name"], service["product"], service["version"]) == ("http", "nginx", "1.27")
    lan.scan(port(80, "http", "nginx", "1.27"))
    assert not lan.events("service_changed", "service_updated")


# --- Findings --------------------------------------------------------------------------


def test_finding_follows_its_port(lan):
    lan.discover(host())
    lan.scan(port(80))
    lan.scan(port(80), port(23, "telnet"))
    assert [f["title"] for f in lan.all("SELECT * FROM findings WHERE active = 1")] == ["Telnet enabled"]
    assert "finding" in lan.review()
    lan.scan(port(80), second_look=Result([host(ports=[port(23, state="closed")])], set()))
    assert not lan.all("SELECT * FROM findings WHERE active = 1")
    assert lan.events("finding_resolved")


def test_dismissed_finding_stays_quiet_when_it_comes_back(lan):
    lan.discover(host())
    lan.scan(port(23, "telnet"))
    with lan.db.write() as c:
        c.execute("UPDATE findings SET dismissed = 1")
    lan.scan(second_look=Result([host(ports=[port(23, state="closed")])], set()))
    lan.scan(port(23, "telnet"))
    assert lan.all("SELECT active, dismissed FROM findings") == [{"active": 1, "dismissed": 1}]
    assert not lan.events("finding", "finding_resolved")


# --- Owed scans ------------------------------------------------------------------------


def queued(lan):
    return [(s["device_id"], s["profile"], s["cause"]) for s in lan.all("SELECT * FROM scans WHERE status = 'queued'")]


def start_owed(lan):
    with lan.db.write() as c:
        inventory.start_owed_scans(c, lan.now)


def test_device_that_was_off_at_night_is_scanned_when_it_returns(lan):
    lan.discover(host())
    lan.scan(port(80))
    with lan.db.write() as c:
        c.execute("UPDATE devices SET pending_ports = NULL")
    for _ in range(3):
        lan.discover()
    with lan.db.write() as c:
        inventory.owe_scans(c, weekly=True, vuln=True)
    start_owed(lan)
    assert queued(lan) == []
    lan.discover(host())
    start_owed(lan)
    start_owed(lan)
    assert queued(lan) == [(1, "deep", "schedule")]
    with lan.db.write() as c:
        c.execute("UPDATE scans SET status = 'done'")
    start_owed(lan)
    assert queued(lan) == [(1, "vuln", "schedule")]


@pytest.mark.parametrize(("mode", "ports", "vuln"), [("full", 1, 1), ("ports", 1, 0), ("discovery", 0, 0)])
def test_exclusions_apply_to_scheduled_scans(lan, mode, ports, vuln):
    lan.discover(host())
    with lan.db.write() as c:
        c.execute("UPDATE devices SET pending_ports = NULL")
        inventory.set_scan_mode(c, 1, mode)
        inventory.owe_scans(c, weekly=True, vuln=True)
    row = lan.all("SELECT pending_ports, pending_vuln FROM devices")[0]
    assert (row["pending_ports"] == "deep", row["pending_vuln"]) == (bool(ports), vuln)


def test_excluding_a_device_drops_its_queued_vuln_scan(lan):
    lan.discover(host())
    with lan.db.write() as c:
        inventory.enqueue(c, 1, "vuln", "schedule", lan.now)
        inventory.set_scan_mode(c, 1, "ports")
    assert queued(lan) == []


# --- Merging ---------------------------------------------------------------------------


def test_merge_moves_history_and_future_sightings(lan):
    lan.discover(host())
    lan.scan(port(80))
    lan.discover(host(), host("10.0.0.30", PHONE, vendor=""))
    lan.scan(port(80), port(443, "https"), device_id=2)
    with lan.db.write() as c:
        inventory.merge_devices(c, 2, 1, lan.now)
    assert [d["id"] for d in lan.all("SELECT id FROM devices")] == [1]
    assert lan.open_ports() == [80, 443]
    assert "device_new" not in lan.review()
    lan.discover(host("10.0.0.30", PHONE, vendor=""))
    assert len(lan.all("SELECT * FROM devices")) == 1


def test_merge_refuses_while_scanning_or_with_itself(lan):
    lan.discover(host(), host("10.0.0.30", PHONE, vendor=""))
    with lan.db.write() as c:
        with pytest.raises(ValueError):
            inventory.merge_devices(c, 1, 1, lan.now)
        c.execute(
            "INSERT INTO scans (profile, cause, device_id, status, queued_at) VALUES ('deep','manual',2,'running',1)"
        )
        with pytest.raises(ValueError):
            inventory.merge_devices(c, 2, 1, lan.now)
        with pytest.raises(ValueError):
            inventory.delete_device(c, 2)
