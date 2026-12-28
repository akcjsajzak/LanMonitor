import time
from datetime import UTC, datetime

import pytest

from lanmonitor.rules import RULES, Service, evaluate, vuln_findings


def script(output="", **data):
    return {"output": output, "data": data}


def ids(*services, host_scripts=None):
    return sorted(f.key.split(":")[0] for f in evaluate(list(services), host_scripts or {}))


def cert(days):
    when = datetime.fromtimestamp(time.time() + days * 86400, UTC)
    return {"ssl-cert": script(validity={"notAfter": when.strftime("%Y-%m-%dT%H:%M:%S")})}


@pytest.mark.parametrize(
    ("service", "expected"),
    [
        (Service("tcp", 23, "telnet"), ["telnet"]),
        (Service("tcp", 2323, "telnet"), ["telnet"]),
        (Service("tcp", 21, "ftp", "vsftpd"), ["ftp"]),
        (Service("tcp", 21, "ftp", scripts={"ftp-anon": script("Anonymous FTP login allowed (FTP code 230)")}),
         ["ftp-anonymous"]),
        (Service("tcp", 990, "ftp", tunnel="ssl"), []),
        (Service("tcp", 6379, "redis"), ["database"]),
        (Service("tcp", 6379, "redis", scripts={"redis-info": script("Version: 7.0.15")}), ["datastore-open"]),
        (Service("tcp", 2375, "docker"), ["docker-api"]),
        (Service("tcp", 2376, "docker", tunnel="ssl"), []),
        (Service("tcp", 1883, "mqtt", scripts={"mqtt-subscribe": script("Topics:")}), ["mqtt-anonymous"]),
        (Service("tcp", 1883, "mqtt", scripts={"mqtt-subscribe": script("ERROR: Connection rejected")}), []),
        (Service("tcp", 80, "http", scripts={"http-title": script("Router admin")}), ["login-http"]),
        (Service("tcp", 80, "http", scripts={"http-title": script("Holiday photos")}), []),
        (Service("tcp", 443, "http", tunnel="ssl", scripts={"http-title": script("Router admin")}), []),
        (Service("tcp", 80, "http", scripts={
            "http-title": script("Did not follow redirect to https://10.0.0.1/login")}), []),
        (Service("tcp", 80, "http", scripts={"http-auth": script("HTTP/1.1 401\n  Basic realm=Router"),
                                             "http-title": script("Login")}), ["basic-auth-http"]),
        (Service("tcp", 5900, "vnc", scripts={"vnc-info": script("Security types:\n    None (1)")}), ["vnc-no-auth"]),
        (Service("tcp", 5900, "vnc", scripts={"vnc-info": script("Security types:\n    VNC Authentication (2)")}),
         ["vnc"]),
        (Service("tcp", 443, "https", scripts=cert(-1)), ["cert-expired"]),
        (Service("tcp", 443, "https", scripts=cert(5)), ["cert-expiring"]),
        (Service("tcp", 443, "https", scripts=cert(60)), []),
        (Service("tcp", 22, "ssh", "OpenSSH", "9.8"), []),
        (Service("tcp", 80), []),
    ],
)  # fmt: skip
def test_rules(service, expected):
    assert ids(service) == expected


def test_smbv1_comes_from_the_host_script():
    old = {"smb-protocols": script("\n  dialects: \n    NT LM 0.12 (SMBv1) [dangerous, but default]\n    2:0:2")}
    assert ids(Service("tcp", 445, "microsoft-ds"), host_scripts=old) == ["smbv1"]
    assert ids(host_scripts={"smb-protocols": script("dialects: 2:0:2")}) == []


def test_rules_survive_malformed_script_data():
    odd = {"ssl-cert": {"output": "", "data": []}, "http-title": {"output": "", "data": {}}}
    assert ids(Service("tcp", 443, "https", scripts=odd)) == []
    assert ids(Service("tcp", 443, "https", scripts={"ssl-cert": script(validity={"notAfter": "soon"})})) == []


def test_rule_ids_are_unique():
    assert len({rule.id for rule in RULES}) == len(RULES)


def test_vuln_verdicts():
    scripts = {
        "ssl-poodle": {
            "output": "State: VULNERABLE\n Risk factor: Medium",
            "data": {"CVE-2014-3566": {"title": "SSL POODLE", "state": "VULNERABLE", "ids": ["CVE:CVE-2014-3566"]}},
        },
        "http-slowloris-check": {
            "output": "State: LIKELY VULNERABLE",
            "data": {"CVE-2007-6750": {"title": "Slowloris", "state": "LIKELY VULNERABLE"}},
        },
        "smb-vuln-x": {"output": "", "data": {"X": {"title": "X", "state": "NOT VULNERABLE"}}},
        "http-csrf": {"output": "Couldn't find any CSRF vulnerabilities.", "data": []},
    }
    found = {f.title: f for f in vuln_findings(scripts, "tcp", 443)}
    assert {title: f.severity for title, f in found.items()} == {"SSL POODLE": "medium", "Slowloris": "low"}
    assert "CVE-2014-3566" in found["SSL POODLE"].detail
