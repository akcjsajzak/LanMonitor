import asyncio
import sys

import pytest

from lanmonitor import nmap, ports

XML = b"""<?xml version="1.0"?><!DOCTYPE nmaprun>
<nmaprun scanner="nmap">
<scaninfo type="syn" protocol="tcp" numservices="4" services="22,80,8000-8001"/>
<scaninfo type="udp" protocol="udp" numservices="1" services="53"/>
<host><status state="up" reason="arp-response"/>
<address addr="10.0.0.10" addrtype="ipv4"/><address addr="00:11:32:aa:bb:cc" addrtype="mac" vendor="Synology"/>
<ports><extraports state="closed" count="3"/>
<port protocol="tcp" portid="80"><state state="open"/>
<service name="http" product="nginx" version="1.27" tunnel="ssl" method="probed"/>
<script id="ssl-cert" output="&#xa;Subject: nas"><table key="validity"><elem key="notAfter">2025-01-01T00:00:00</elem>
</table><elem key="pem">-----BEGIN</elem></script></port></ports>
<hostscript><script id="nbstat" output="x"><elem key="server_name">NAS</elem></script></hostscript></host>
<host><status state="down" reason="no-response"/><address addr="10.0.0.11" addrtype="ipv4"/></host>
<host timedout="true"><status state="up" reason="localhost-response"/><address addr="10.0.0.2" addrtype="ipv4"/></host>
<runstats><finished exit="success"/></runstats></nmaprun>"""


def test_parse():
    result = nmap.parse(XML)
    assert result.covered == {("tcp", 22), ("tcp", 80), ("tcp", 8000), ("tcp", 8001), ("udp", 53)}
    nas, me = result.hosts
    assert (nas.ip, nas.mac, nas.vendor, nas.is_self) == ("10.0.0.10", "00:11:32:AA:BB:CC", "Synology", False)
    assert (me.is_self, me.timed_out) == (True, True)
    (web,) = nas.ports
    assert (web.key, web.product, web.tunnel, web.probed) == (("tcp", 80), "nginx", "ssl", True)
    assert web.scripts["ssl-cert"]["data"] == {"validity": {"notAfter": "2025-01-01T00:00:00"}}
    assert nas.scripts["nbstat"]["data"]["server_name"] == "NAS"


@pytest.mark.parametrize(
    "xml",
    [
        b"",
        b"<nmaprun>",
        b"<nmaprun></nmaprun>",
        b'<nmaprun><runstats><finished exit="error" errormsg="boom"/></runstats></nmaprun>',
    ],
)
def test_incomplete_output_is_an_error_not_an_empty_network(xml):
    with pytest.raises(nmap.NmapError):
        nmap.parse(xml)


@pytest.mark.parametrize("target", ["--script=evil", "10.0.0.1 --script=evil", "example.com", ""])
def test_only_plain_addresses_reach_the_command_line(target):
    for build in (
        lambda: nmap.port_scan_commands("deep", [target]),
        lambda: nmap.presence_args([target]),
        lambda: nmap.vuln_args("vuln", {("tcp", 80)}, [target]),
    ):
        with pytest.raises(ValueError):
            build()


def test_scan_types_match_the_ports():
    assert nmap.verify_args({("tcp", 80)}, ["10.0.0.1"])[:1] == ["-sS"]
    args = nmap.verify_args({("tcp", 80), ("udp", 53)}, ["10.0.0.1"])
    assert args[:2] == ["-sS", "-sU"] and "T:80,U:53" in args


def test_runs_are_combined_per_host():
    tcp = nmap.Result([nmap.Host("10.0.0.1", ports=[nmap.Port("tcp", 80, "open")])], {("tcp", 80)})
    udp = nmap.Result([nmap.Host("10.0.0.1", ports=[nmap.Port("udp", 53, "open")])], {("udp", 53)})
    both = nmap.combine([tcp, udp])
    assert [p.key for p in both.hosts[0].ports] == [("tcp", 80), ("udp", 53)]
    assert both.covered == {("tcp", 80), ("udp", 53)}


def fake_nmap(tmp_path, body):
    script = tmp_path / "nmap"
    script.write_text(f"#!{sys.executable}\nimport sys, time\n{body}\n")
    script.chmod(0o755)
    return str(script)


def test_run_reports_what_nmap_complained_about(tmp_path):
    binary = fake_nmap(tmp_path, "sys.exit('You requested a scan type which requires root privileges.')")
    with pytest.raises(nmap.NmapError, match="root privileges"):
        asyncio.run(nmap.run(binary, [], 5))
    with pytest.raises(nmap.NmapError, match="Could not start"):
        asyncio.run(nmap.run(str(tmp_path / "missing"), [], 5))


def test_run_gives_up_on_a_hung_scan(tmp_path):
    with pytest.raises(nmap.NmapError, match="Gave up"):
        asyncio.run(nmap.run(fake_nmap(tmp_path, "time.sleep(60)"), [], 0.5))


@pytest.mark.parametrize("spec", ["", "22", "22,80", "1-65535", "1-3,5,7-9"])
def test_port_sets_round_trip(spec):
    assert ports.compact(ports.parse(spec)) == spec
