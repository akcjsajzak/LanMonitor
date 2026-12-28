"""What counts as risky.

To add a rule, append a `Rule` to `RULES`. Its `match` receives one open service and
returns False/None for no match, True, or a string with specifics to show.

These are judgements about a home LAN: a finding means "worth a look", and each one can
be dismissed from the Risks page.
"""

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

SEVERITIES = ("critical", "high", "medium", "low")
CERT_WARNING_DAYS = 14


@dataclass
class Service:
    proto: str
    port: int
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""
    scripts: dict = field(default_factory=dict)

    @classmethod
    def from_row(cls, row) -> "Service":
        return cls(
            row["proto"], row["port"], row["name"], row["product"], row["version"],
            row["extrainfo"], row["tunnel"], json.loads(row["scripts"]),
        )  # fmt: skip

    def named(self, *names: str) -> bool:
        return self.name in names

    def output(self, script: str) -> str:
        return self.scripts.get(script, {}).get("output", "")

    def data(self, script: str) -> dict:
        data = self.scripts.get(script, {}).get("data")
        return data if isinstance(data, dict) else {}

    @property
    def encrypted(self) -> bool:
        return self.tunnel == "ssl" or self.name in ("https", "ftps", "imaps", "ldaps")


@dataclass
class Rule:
    id: str
    severity: str
    title: str
    why: str
    fix: str
    match: Callable[[Service], bool | str | None]


@dataclass
class Finding:
    key: str
    source: str
    severity: str
    title: str
    detail: str
    fix: str = ""
    proto: str | None = None
    port: int | None = None


def _on(proto: str, *numbers: int) -> Callable[[Service], bool]:
    return lambda s: s.proto == proto and s.port in numbers


def _certificate_expiry(service: Service) -> datetime | None:
    validity = service.data("ssl-cert").get("validity")
    text = validity.get("notAfter") if isinstance(validity, dict) else None
    try:
        return datetime.fromisoformat(text).replace(tzinfo=UTC) if text else None
    except ValueError:
        return None


def _cert_expired(service: Service) -> str | None:
    expiry = _certificate_expiry(service)
    return f"Expired on {expiry:%Y-%m-%d}." if expiry and expiry.timestamp() < time.time() else None


def _cert_expiring(service: Service) -> str | None:
    expiry = _certificate_expiry(service)
    if expiry and 0 <= expiry.timestamp() - time.time() < CERT_WARNING_DAYS * 86400:
        return f"Expires on {expiry:%Y-%m-%d}."
    return None


def _login_over_http(service: Service) -> str | None:
    title = service.output("http-title").splitlines()[:1]
    if service.encrypted or not service.name.startswith("http") or not title:
        return None
    # A redirect usually means "go to HTTPS", which is what we want to see.
    if "Did not follow redirect" in title[0]:
        return None
    if re.search(r"\b(log[- ]?in|sign[- ]?in|admin\w*|router|gateway|management|password)\b", title[0], re.I):
        return f"Page title: {title[0].strip()}"
    return None


def _mqtt_anonymous(service: Service) -> bool:
    return "mqtt-subscribe" in service.scripts and "ERROR" not in service.output("mqtt-subscribe")


RULES = [
    Rule(
        "docker-api", "critical", "Docker API open without TLS",
        "Anyone who can reach this port controls the machine: they can start a container with full disk access.",
        "Stop dockerd listening on TCP, or require client certificates.",
        lambda s: s.port == 2375 or (s.named("docker") and not s.encrypted),
    ),
    Rule(
        "adb", "critical", "Android debugging (ADB) open to the network",
        "Gives a remote shell on the device, often without any prompt.",
        "Turn off USB/network debugging in the device's developer options.",
        lambda s: s.named("adb") or "Android Debug Bridge" in s.product,
    ),
    Rule(
        "vnc-no-auth", "critical", "VNC without a password",
        "Anyone on the LAN can see and control the screen.",
        "Set a VNC password, or only allow VNC through SSH.",
        lambda s: bool(re.search(r"^\s*None \(1\)", s.output("vnc-info"), re.M)),
    ),
    Rule(
        "x11", "critical", "X11 display open to everyone",
        "Any client can read the screen and record keystrokes.",
        "Start X with -nolisten tcp and remove “xhost +”.",
        lambda s: "X server access is granted" in s.output("x11-access"),
    ),
    Rule(
        "telnet", "high", "Telnet enabled",
        "Passwords cross the network in clear text. Telnet is also the main way IoT botnets spread.",
        "Turn telnet off and use SSH. If the device has no such option, isolate it.",
        lambda s: s.named("telnet", "telnets") or _on("tcp", 23)(s),
    ),
    Rule(
        "r-services", "high", "rsh/rlogin/rexec enabled",
        "These predate encryption and trust the caller's claimed identity.",
        "Disable them and use SSH.",
        _on("tcp", 512, 513, 514),
    ),
    Rule(
        "ftp-anonymous", "high", "FTP allows anonymous login",
        "Anyone can list files, and possibly write them.",
        "Disable anonymous access, or turn FTP off.",
        lambda s: "Anonymous FTP login allowed" in s.output("ftp-anon"),
    ),
    Rule(
        "sshv1", "high", "SSH accepts protocol version 1",
        "Version 1 is broken and its traffic can be decrypted.",
        "Set “Protocol 2”, or update the device's firmware.",
        lambda s: "sshv1" in s.scripts,
    ),
    Rule(
        "datastore-open", "high", "Database open without a login",
        "The scanner could query it without credentials, so anyone on the LAN can too.",
        "Require a password and bind the service to localhost or to the hosts that need it.",
        lambda s: (
            ("redis-info" in s.scripts and "Version" in s.output("redis-info"))
            or ("mongodb-info" in s.scripts and "version" in s.output("mongodb-info").lower())
            or "memcached-info" in s.scripts
            or (s.port == 9200 and "Elasticsearch" in s.product and bool(s.version))
        ),
    ),
    Rule(
        "snmp-public", "medium", "SNMP readable with the default community “public”",
        "Reveals interfaces, connected devices and software versions to anyone who asks.",
        "Turn SNMP off, change the community string, or move to SNMPv3.",
        lambda s: s.output("snmp-sysdescr").strip().partition("\n")[0],
    ),
    Rule(
        "mqtt-anonymous", "medium", "MQTT broker accepts anonymous clients",
        "Anyone on the LAN can read messages and may be able to control smart home devices.",
        "Set “allow_anonymous false” and give each client a login.",
        _mqtt_anonymous,
    ),
    Rule(
        "basic-auth-http", "medium", "Password sent over unencrypted HTTP",
        "The page asks for HTTP Basic credentials without TLS, so the password can be read in transit.",
        "Switch the device to HTTPS, or put it behind a TLS reverse proxy.",
        lambda s: not s.encrypted and "Basic" in s.output("http-auth"),
    ),
    Rule(
        "ftp", "medium", "FTP enabled",
        "Plain FTP sends passwords and files unencrypted.",
        "Use SFTP instead.",
        lambda s: s.named("ftp") and not s.encrypted,
    ),
    Rule(
        "tftp", "medium", "TFTP enabled",
        "TFTP has no login at all. Network gear often serves its configuration this way.",
        "Turn it off unless you use it for network boot.",
        _on("udp", 69),
    ),
    Rule(
        "database", "medium", "Database reachable from the LAN",
        "Databases are rarely meant to be reached by every device in the house.",
        "Bind it to localhost, or firewall it to the hosts that need it.",
        lambda s: s.named(
            "mysql", "postgresql", "ms-sql-s", "oracle-tns", "redis", "mongodb", "mongod",
            "memcache", "memcached", "cassandra", "couchdb", "influxdb",
        ),
    ),
    Rule(
        "cert-expired", "medium", "TLS certificate has expired",
        "Browsers warn about it, which trains you to click through warnings.",
        "Renew the certificate.",
        _cert_expired,
    ),
    Rule(
        "cert-expiring", "low", f"TLS certificate expires within {CERT_WARNING_DAYS} days",
        "Automatic renewal may have stopped working.",
        "Renew the certificate, or check the renewal job.",
        _cert_expiring,
    ),
    Rule(
        "rdp", "low", "Remote Desktop enabled",
        "A frequent target when another device on the LAN is compromised.",
        "Require Network Level Authentication, and turn it off if unused.",
        lambda s: s.named("ms-wbt-server"),
    ),
    Rule(
        "vnc", "low", "VNC enabled",
        "VNC passwords are weak by design (8 characters) and the session is usually unencrypted.",
        "Tunnel it through SSH, or turn it off if unused.",
        lambda s: s.named("vnc", "vnc-http"),
    ),
    Rule(
        "login-http", "low", "Login or admin page without HTTPS",
        "What you type on this page can be read in transit.",
        "Enable HTTPS on the device if it offers it.",
        _login_over_http,
    ),
    Rule(
        "camera", "low", "Camera stream reachable",
        "Many cameras serve video without asking for a password.",
        "Check that the stream needs a password.",
        lambda s: s.named("rtsp"),
    ),
    Rule(
        "nfs", "low", "NFS shares offered",
        "NFS trusts the client's IP address and claimed user, not a password.",
        "Check that exports are limited to the hosts that need them.",
        lambda s: s.named("nfs") or _on("tcp", 2049)(s),
    ),
]  # fmt: skip

# When the first of a pair matches a port, the second would only repeat it.
SUPERSEDES = {
    "ftp-anonymous": "ftp",
    "datastore-open": "database",
    "vnc-no-auth": "vnc",
    "basic-auth-http": "login-http",
}


def evaluate(services: list[Service], host_scripts: dict) -> list[Finding]:
    findings = []
    for service in services:
        matched = {rule.id: (rule, hit) for rule in RULES if (hit := rule.match(service))}
        for stronger, weaker in SUPERSEDES.items():
            if stronger in matched:
                matched.pop(weaker, None)
        for rule, hit in matched.values():
            findings.append(
                Finding(
                    key=f"{rule.id}:{service.proto}/{service.port}",
                    source="rule",
                    severity=rule.severity,
                    title=rule.title,
                    detail=f"{rule.why} {hit}" if isinstance(hit, str) else rule.why,
                    fix=rule.fix,
                    proto=service.proto,
                    port=service.port,
                )
            )
    if "SMBv1" in host_scripts.get("smb-protocols", {}).get("output", ""):
        findings.append(
            Finding(
                key="smbv1",
                source="rule",
                severity="high",
                title="SMBv1 enabled",
                detail="The file sharing protocol WannaCry spread through. It has been deprecated since 2014.",
                fix="Turn off SMBv1/CIFS on the device. Everything since Windows Vista speaks SMBv2.",
                proto="tcp",
                port=445,
            )  # fmt: skip
        )
    return findings


# --- Results of nmap's vuln scripts ----------------------------------------------------


def vuln_findings(scripts: dict, proto: str | None = None, port: int | None = None) -> list[Finding]:
    """Findings from scripts that reported a structured VULNERABLE verdict.

    Scripts that only print free text are left to the raw output on the scan page: much of
    it is "nothing found", and there is no reliable way to tell it apart.
    """
    findings = []
    for script, result in scripts.items():
        entries = result["data"].items() if isinstance(result["data"], dict) else ()
        for identifier, entry in entries:
            state = entry.get("state", "") if isinstance(entry, dict) else ""
            if not isinstance(state, str) or not state.startswith(("VULNERABLE", "LIKELY VULNERABLE")):
                continue
            where = f"{proto}/{port}" if port else "host"
            findings.append(
                Finding(
                    key=f"{script}:{identifier}:{where}",
                    source="vuln",
                    severity=_vuln_severity(script, state, result["output"]),
                    title=entry.get("title") or identifier,
                    detail=_vuln_detail(script, state, identifier, entry),
                    proto=proto,
                    port=port,
                )
            )
    return findings


def _vuln_severity(script: str, state: str, output: str) -> str:
    # Any web server without a connection limit matches this one, and the impact is that
    # someone on your own LAN could make that page slow.
    if script == "http-slowloris-check":
        return "low"
    factors = [f.lower() for f in re.findall(r"Risk factor: (High|Medium|Low)", output, re.I)]
    severity = min(factors, key=SEVERITIES.index) if factors else "high"
    if state.startswith("LIKELY"):
        severity = {"high": "medium", "medium": "low"}.get(severity, severity)
    return severity


def _vuln_detail(script: str, state: str, identifier: str, entry: dict) -> str:
    description = entry.get("description") or ""
    if isinstance(description, list):
        description = " ".join(str(line) for line in description)
    ids = entry.get("ids") or []
    reference = ", ".join(i.split(":", 1)[-1] for i in ids if isinstance(i, str)) or identifier
    text = " ".join(str(description).split())
    return f"{text[:600]} ({reference}; {state.lower()} according to nmap's {script})".strip()
