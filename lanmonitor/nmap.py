"""Running nmap and turning its XML into Python objects.

Command lines are assembled from fixed profiles plus validated IP addresses. Nothing a
user types ever becomes an nmap option.
"""

import asyncio
import ipaddress
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from . import ports as portsets

# Extra detail gathered with every port scan. All are in nmap's "safe" category.
INFO_SCRIPTS = (
    "ftp-anon,http-auth,http-title,memcached-info,mongodb-info,nbstat,redis-info,"
    "smb-protocols,snmp-sysdescr,ssl-cert,sshv1,vnc-info,x11-access"
)
# -sV always runs this script on MQTT brokers, and by default it subscribes to every topic
# and prints live messages. One harmless topic is enough to see whether anyone may connect.
SCRIPT_ARGS = "mqtt-subscribe.topic=$SYS/broker/version,mqtt-subscribe.listen-msgs=1,mqtt-subscribe.listen-time=2"

UDP_PORTS = (
    "53,67,69,111,123,137,161,500,514,520,623,1194,1434,1701,1900,3478,4500,5060,"
    "5351,5353,5355,5683,10001,11211,19132,27015,34197,41641,47808,51820"
)

MAX_SCRIPT_OUTPUT = 4000


class NmapError(Exception):
    pass


@dataclass
class Port:
    proto: str
    number: int
    state: str
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""
    probed: bool = False  # identified by talking to it, not guessed from the port number
    scripts: dict = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, int]:
        return self.proto, self.number


@dataclass
class Host:
    ip: str
    mac: str = ""
    vendor: str = ""
    hostname: str = ""
    is_self: bool = False
    timed_out: bool = False
    ports: list[Port] = field(default_factory=list)
    scripts: dict = field(default_factory=dict)


@dataclass
class Result:
    hosts: list[Host]
    covered: set[tuple[str, int]]


# --- Command lines ---------------------------------------------------------------------


# All use -n. Nmap's own reverse DNS stalls for half a minute per run when the router
# refuses lookups for names it does not know, so `network.hostnames` does that job.


def discovery_args(subnets: list[str]) -> list[str]:
    return ["-sn", "-n", "-T4", *subnets]


def presence_args(ips: list[str]) -> list[str]:
    return ["-sn", "-n", *_checked(ips)]


def port_scan_commands(profile: str, ips: list[str]) -> list[list[str]]:
    """The nmap runs that make up a port scan, one after the other."""
    common = ["-n", "-sV", "--script", INFO_SCRIPTS, "--script-args", SCRIPT_ARGS]
    if profile == "standard":
        return [["-sS", "--top-ports", "1000", *common, "--host-timeout", "20m", *_checked(ips)]]
    # The rate cap keeps 65k ports from flooding small devices, and bounds the scan time
    # of firewalled hosts that never answer.
    gentle = ["-T4", "--max-retries", "2", "--max-rate", "1000", "--host-timeout", "30m"]
    return [
        ["-sS", "-p", "1-65535", *common, *gentle, *_checked(ips)],
        # Most UDP ports stay silent, and at the default intensity nmap then tries every
        # probe it has: 12 minutes per device. Low intensity still sends each port the
        # probe meant for it, and takes 30 seconds.
        ["-sU", "-p", UDP_PORTS, "--version-intensity", "2", *common, *gentle, *_checked(ips)],
    ]


def verify_args(ports: set[tuple[str, int]], ips: list[str]) -> list[str]:
    """A second look at ports that seem to have closed."""
    types = [flag for flag, proto in (("-sS", "tcp"), ("-sU", "udp")) if any(p == proto for p, _ in ports)]
    return [*types, "-n", "-p", portsets.nmap_arg(ports), "--host-timeout", "5m", *_checked(ips)]


def vuln_args(scripts: str, ports: set[tuple[str, int]], ips: list[str]) -> list[str]:
    types = [flag for flag, proto in (("-sS", "tcp"), ("-sU", "udp")) if any(p == proto for p, _ in ports)]
    return [
        *types, "-n", "-sV", "-p", portsets.nmap_arg(ports), "--script", scripts,
        "--script-args", SCRIPT_ARGS, "--script-timeout", "5m", "--host-timeout", "45m", *_checked(ips),
    ]  # fmt: skip


def _checked(ips: list[str]) -> list[str]:
    return [str(ipaddress.IPv4Address(ip)) for ip in ips]


# --- Running ---------------------------------------------------------------------------


async def run(binary: str, args: list[str], timeout: float) -> bytes:
    """Run nmap and return its XML. Cancelling the task kills the process."""
    try:
        process = await asyncio.create_subprocess_exec(
            binary, "--privileged", *args, "-oX", "-",
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )  # fmt: skip
    except OSError as error:
        raise NmapError(f"Could not start nmap: {error}") from error
    try:
        async with asyncio.timeout(timeout):
            stdout, stderr = await process.communicate()
    except TimeoutError:
        raise NmapError(f"Gave up after {timeout / 60:.0f} minutes") from None
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
    if process.returncode != 0:
        message = stderr.decode(errors="replace").strip() or f"nmap exited with code {process.returncode}"
        raise NmapError(message[-500:])
    return stdout


# --- Parsing ---------------------------------------------------------------------------


def parse(xml: bytes) -> Result:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as error:
        raise NmapError(f"Could not read nmap's output: {error}") from error
    finished = root.find("runstats/finished")
    if finished is None or finished.get("exit") != "success":
        raise NmapError((finished.get("errormsg") if finished is not None else "") or "nmap did not finish")
    covered = {
        (info.get("protocol", ""), number)
        for info in root.findall("scaninfo")
        for number in portsets.parse(info.get("services", ""))
    }
    hosts = [_host(e) for e in root.findall("host") if e.find("status").get("state") == "up"]
    return Result([h for h in hosts if h.ip], covered)


def combine(results: list[Result]) -> Result:
    """One result out of several runs against the same device."""
    hosts: dict[str, Host] = {}
    for result in results:
        for host in result.hosts:
            if earlier := hosts.get(host.ip):
                earlier.ports += host.ports
                earlier.scripts |= host.scripts
                earlier.timed_out |= host.timed_out
            else:
                hosts[host.ip] = host
    return Result(list(hosts.values()), set().union(*(result.covered for result in results)))


def _host(element: ET.Element) -> Host:
    host = Host(ip="", timed_out=element.get("timedout") == "true")
    host.is_self = element.find("status").get("reason") == "localhost-response"
    for address in element.findall("address"):
        if address.get("addrtype") == "ipv4":
            host.ip = address.get("addr", "")
        elif address.get("addrtype") == "mac":
            host.mac = address.get("addr", "").upper()
            host.vendor = address.get("vendor", "")
    host.ports = [_port(e) for e in element.findall("ports/port")]
    host.scripts = _scripts(element.findall("hostscript/script"))
    return host


def _port(element: ET.Element) -> Port:
    port = Port(element.get("protocol"), int(element.get("portid")), element.find("state").get("state"))
    service = element.find("service")
    if service is not None:
        for attribute in ("name", "product", "version", "extrainfo", "tunnel"):
            setattr(port, attribute, service.get(attribute, ""))
        port.probed = service.get("method") == "probed"
    port.scripts = _scripts(element.findall("script"))
    return port


def _scripts(elements: list[ET.Element]) -> dict:
    return {
        e.get("id"): {"output": e.get("output", "").strip("\n")[:MAX_SCRIPT_OUTPUT], "data": _structure(e)}
        for e in elements
    }


def _structure(element: ET.Element) -> dict | list:
    """Nmap's <table>/<elem> tree as dicts, or as a list where entries have no keys."""
    keyed, plain = {}, []
    for child in element:
        value = _structure(child) if child.tag == "table" else (child.text or "")
        key = child.get("key")
        if key is None:
            plain.append(value)
        elif key != "pem":
            keyed[key] = value
    return keyed or plain
