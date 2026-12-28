"""Process-level configuration, read from the environment.

Anything you might want to change while the app runs (subnets, schedule) lives in the
database instead and is edited on the Settings page; see `db.DEFAULT_SETTINGS`.
"""

import os
from dataclasses import dataclass, field
from pathlib import Path

# Nmap's "vuln" category, minus what must never run unattended:
#   dos       can crash the target by design
#   external  sends details about your network to third parties
# and three scripts that leave something behind on the target: uploaded files, junk
# submitted through every web form, and a new Drupal administrator account.
VULN_SCRIPTS = (
    "vuln and not (dos or external or broadcast)"
    " and not (http-fileupload-exploiter or http-stored-xss or http-vuln-cve2014-3704)"
)


def _env(name: str, default: str) -> str:
    return os.environ.get(name) or default


@dataclass
class Config:
    data_dir: Path = field(default_factory=lambda: Path(_env("LANMON_DATA", "data")))
    host: str = field(default_factory=lambda: _env("LANMON_HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: int(_env("LANMON_PORT", "8080")))
    nmap: str = field(default_factory=lambda: _env("LANMON_NMAP", "nmap"))
    # How many devices are port-scanned at the same time.
    parallel_scans: int = field(default_factory=lambda: int(_env("LANMON_PARALLEL_SCANS", "4")))
    vuln_scripts: str = field(default_factory=lambda: _env("LANMON_VULN_SCRIPTS", VULN_SCRIPTS))

    @property
    def db_path(self) -> Path:
        return self.data_dir / "lanmonitor.db"
