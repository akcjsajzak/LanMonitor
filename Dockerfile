FROM python:3.13-slim-trixie

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap libcap2-bin tzdata \
    && rm -rf /var/lib/apt/lists/* \
    # Raw sockets for nmap only. The web app itself runs as an ordinary user without privileges.
    && setcap cap_net_raw+ep /usr/bin/nmap \
    && useradd --uid 1000 --no-create-home lanmonitor \
    && install -d -o lanmonitor /data

COPY --from=ghcr.io/astral-sh/uv:0.8 /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-cache && rm /usr/local/bin/uv
COPY lanmonitor ./lanmonitor
RUN .venv/bin/python -m compileall -q lanmonitor

ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1 LANMON_DATA=/data
USER lanmonitor
VOLUME /data
HEALTHCHECK --start-period=20s CMD ["python", "-c", "import os, urllib.request as r; r.urlopen(f\"http://127.0.0.1:{os.environ.get('LANMON_PORT') or 8080}/healthz\", timeout=4)"]
CMD ["python", "-m", "lanmonitor"]
