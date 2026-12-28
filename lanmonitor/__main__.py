"""`python -m lanmonitor` starts the server; `python -m lanmonitor reset-password` does what it says."""

import logging
import sys

import uvicorn

from . import auth
from .config import Config
from .db import Database
from .web import create_app


def main() -> None:
    config = Config()
    if sys.argv[1:] == ["reset-password"]:
        with Database(config.db_path).write() as c:
            code = auth.reset(c)
        print(f"Password removed. Open /setup and use the code {code} to choose a new one.")
        return
    if sys.argv[1:]:
        sys.exit("usage: python -m lanmonitor [reset-password]")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    uvicorn.run(create_app(config), host=config.host, port=config.port, access_log=False, server_header=False)


main()
