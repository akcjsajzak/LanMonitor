"""Facts about the machine we run on, and about MAC addresses."""

import asyncio
import ipaddress
import socket
import struct
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

MAX_HOSTS = 4096


def _default_interface() -> str | None:
    for line in Path("/proc/net/route").read_text().splitlines()[1:]:
        fields = line.split()
        if fields[1] == "00000000":
            return fields[0]
    return None


def detect_subnets() -> list[str]:
    """The directly connected subnet(s) on the interface that holds the default route."""
    interface = _default_interface()
    found = []
    for line in Path("/proc/net/route").read_text().splitlines()[1:]:
        fields = line.split()
        name, destination, gateway, mask = fields[0], fields[1], fields[2], fields[7]
        if name == interface and gateway == "00000000" and destination != "00000000":
            address = socket.inet_ntoa(struct.pack("<L", int(destination, 16)))
            netmask = socket.inet_ntoa(struct.pack("<L", int(mask, 16)))
            found.append(str(ipaddress.ip_network(f"{address}/{netmask}")))
    return found


def parse_subnets(text: str) -> list[str]:
    """Validate user input. Raises ValueError with a message fit to show on the page."""
    subnets = []
    for part in text.replace(",", " ").split():
        try:
            network = ipaddress.ip_network(part, strict=False)
        except ValueError:
            raise ValueError(f"“{part}” is not a subnet. Use a form like 192.168.1.0/24.") from None
        if network.version != 4:
            raise ValueError("Only IPv4 subnets can be scanned.")
        if not network.is_private:
            raise ValueError(f"{network} is not a private range. LanMonitor only scans your own LAN.")
        if network.num_addresses > MAX_HOSTS:
            raise ValueError(f"{network} is too large. The limit is a /20 ({MAX_HOSTS} addresses).")
        subnets.append(str(network))
    return subnets


def own_mac(ip: str) -> str | None:
    """MAC of the local interface that owns `ip`.

    Nmap reports no MAC for the machine it runs on, so without this the scanner's own
    host would be the one device identified by IP address.
    """
    interface = _interface_towards(ip)
    path = Path(f"/sys/class/net/{interface}/address")
    if not interface or not path.exists():
        return None
    mac = path.read_text().strip().upper()
    return None if mac in ("", "00:00:00:00:00:00") else mac


def _interface_towards(ip: str) -> str | None:
    target = struct.unpack("<L", socket.inet_aton(ip))[0]
    best: tuple[int, str] | None = None
    for line in Path("/proc/net/route").read_text().splitlines()[1:]:
        fields = line.split()
        destination, mask = int(fields[1], 16), int(fields[7], 16)
        if target & mask == destination:
            candidate = (mask.bit_count(), fields[0])
            best = max(best, candidate) if best else candidate
    return best[1] if best else None


async def hostnames(ips: list[str], budget: float = 5.0) -> dict[str, str]:
    """Reverse DNS for many addresses at once; whatever has not answered in time is left out."""

    def look_up(ip: str) -> str:
        try:
            return socket.getnameinfo((ip, 0), socket.NI_NAMEREQD)[0].rstrip(".")
        except OSError:
            return ""

    if not ips:
        return {}
    loop = asyncio.get_running_loop()
    pool = ThreadPoolExecutor(max_workers=min(len(ips), 32))
    lookups = {loop.run_in_executor(pool, look_up, ip): ip for ip in ips}
    try:
        done, _ = await asyncio.wait(lookups, timeout=budget)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return {lookups[future]: name for future in done if (name := future.result())}


def is_private_mac(mac: str, vendor: str) -> bool:
    """True for randomised ("private") Wi-Fi addresses.

    They set the locally-administered bit. So do virtual NICs such as QEMU's 52:54:00,
    but nmap knows those by name, so a recognised vendor rules randomisation out.
    """
    return bool(int(mac[:2], 16) & 0b10) and not vendor
