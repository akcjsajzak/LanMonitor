# LanMonitor

Watches your home network with nmap and answers three questions:

- **What changed?** New devices, newly opened ports and new risks wait on the home page until you review them.
- **What do I have?** Every device, with its vendor, addresses, open ports, and the name and notes you give it.
- **What is risky?** Telnet, SMBv1, open databases, expired certificates and similar, each with what to do about it.

It is one Python process with a SQLite file. Nothing about your network leaves the machine.

## Install

You need a Linux machine that is always on, connected to the LAN, with Docker. Docker Desktop on
macOS or Windows will not work: its containers cannot see the real network.

```sh
docker compose up -d --build
docker compose logs lanmonitor    # shows a one-time setup code
```

Open `http://<that machine>:8080`, enter the setup code and choose a password. Devices appear within
seconds, and their ports over the next few minutes.

Then, before the first Sunday night:

1. On **Devices**, mark the ones you recognise as known.
2. On the home page, decide whether printers and cameras should be **excluded** from vulnerability scans.

## What it does, and when

| Scan | When | What |
|---|---|---|
| Discovery | every 5 minutes | ARP sweep of the subnet |
| Quick scan | nightly at 03:00, and when a new device appears | 1,000 common TCP ports, with software versions |
| Full scan | Sundays, instead of the quick scan | all TCP ports and 30 common UDP ports |
| Vulnerability scan | after the full scan | nmap's `vuln` scripts on the open ports |

Times are editable under **Settings**. A device that is off when a scan is due gets it the next time it
is seen. **Scans** has buttons to start, stop and pause everything.

### Vulnerability scans can upset fragile devices

They send real exploit probes to every device you have not excluded. LanMonitor always leaves out scripts that:

- are meant to crash the target (`dos`),
- send data to third parties (`external`),
- leave something behind: uploaded files, junk submitted through web forms, a new admin account.

That does not make the rest harmless. If a device stops answering during a scan, the home page says so
and offers to exclude it. To limit a device yourself, change **Scheduled scans** on its page.

## How it decides what is news

A change feed is only useful if you can believe it, so:

- The first scan of a device is its baseline. A port is reported as *opened* only if an earlier scan
  checked it and found it closed.
- A port is reported as *closed* only after a second scan agrees.
- Devices are recognised by MAC address, so a new IP address from DHCP is not a new device.
- Phones with a randomised "private" MAC go to a separate low-priority list. If one shows up twice, merge
  the two under **Same as another device?** on its page.
- New ports from 32768 up are low priority too, because systems open those at random.

## Limits

- **IPv4 only.** A service that listens only on IPv6 is not seen.
- **One subnet, ideally.** Others can be added in Settings, but across a router there are no MAC
  addresses, so devices there are identified by IP address.
- **No notifications.** You have to open the page. The browser tab shows the number of items to review.
- **Plain HTTP.** Your password crosses the LAN unencrypted unless you put a TLS reverse proxy in front. The
  proxy must pass the original `Host` header; set `LANMON_HOST=127.0.0.1` to close the direct route.

## Upkeep

```sh
docker compose up -d --build                                               # upgrade after a git pull
docker compose exec lanmonitor python -m lanmonitor reset-password         # forgot the password
docker compose exec lanmonitor python -c \
  "import sqlite3; sqlite3.connect('/data/lanmonitor.db').execute(\"VACUUM INTO '/data/backup.db'\")"
docker compose cp lanmonitor:/data/backup.db .                             # back up
```

Settings read from the environment, for example in a `.env` file next to `compose.yaml`:

| Variable | Default | |
|---|---|---|
| `LANMON_PORT` | `8080` | Port of the web page |
| `LANMON_HOST` | `0.0.0.0` | Address to listen on |

`LANMON_PARALLEL_SCANS` (4) and `LANMON_VULN_SCRIPTS` (an nmap script expression) also exist; add them to
`compose.yaml` if you need them.

## Changing it

```sh
uv sync
uv run pytest
sudo LANMON_DATA=./data .venv/bin/python -m lanmonitor    # nmap needs root outside the container
```

| File | |
|---|---|
| `rules.py` | What counts as risky. Start here to add a check: one `Rule(...)` entry each. |
| `inventory.py` | Turns scan results into devices, ports and events. |
| `scheduler.py` | Decides when to scan, and runs the queue. |
| `nmap.py` | The nmap command lines and the XML parser. |
| `queries.py`, `web.py`, `templates/` | The pages. |
| `auth.py`, `db.py`, `network.py` | Password and sessions, database schema, facts about this machine. |

The web app has no special privileges. Only the nmap binary may send raw packets, and what you type in the
browser never becomes an nmap option. `static/htmx.min.js` is [htmx](https://htmx.org) 2.0.11 (0BSD licence).
