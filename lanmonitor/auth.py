"""One password, server-side sessions, and protection against cross-site requests."""

import hashlib
import hmac
import secrets
import sqlite3
import time
from urllib.parse import urlsplit

from fastapi import Request

from .db import get_setting, set_setting

COOKIE = "lanmonitor_session"
SESSION_SECONDS = 30 * 86400
MIN_PASSWORD = 10

MAX_FAILURES = 5
LOCKOUT_SECONDS = 60
_failures: dict[str, list[float]] = {}


def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024)


def set_password(c: sqlite3.Connection, password: str) -> None:
    salt = secrets.token_bytes(16)
    set_setting(c, "password", f"{salt.hex()}:{_scrypt(password, salt).hex()}")
    c.execute("DELETE FROM settings WHERE key = 'setup_code'")
    c.execute("DELETE FROM sessions")


def check_password(stored: str, password: str) -> bool:
    salt, _, digest = stored.partition(":")
    return hmac.compare_digest(_scrypt(password, bytes.fromhex(salt)).hex(), digest)


def reset(c: sqlite3.Connection) -> str:
    """Forget the password. Returns the code needed to choose a new one."""
    c.execute("DELETE FROM settings WHERE key = 'password'")
    c.execute("DELETE FROM sessions")
    code = secrets.token_hex(4)
    set_setting(c, "setup_code", code)
    return code


def ensure_setup_code(c: sqlite3.Connection) -> str | None:
    """The code that proves whoever sets the first password can also read our log."""
    if get_setting(c, "password"):
        return None
    return get_setting(c, "setup_code") or reset(c)


def check_setup_code(c: sqlite3.Connection, code: str) -> bool:
    expected = get_setting(c, "setup_code")
    return bool(expected) and hmac.compare_digest(code.strip().encode(), expected.encode())


# --- Sessions --------------------------------------------------------------------------


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def start_session(c: sqlite3.Connection) -> str:
    token = secrets.token_urlsafe(32)
    c.execute("INSERT INTO sessions VALUES (?, ?)", (_hash(token), int(time.time()) + SESSION_SECONDS))
    return token


def is_valid(c: sqlite3.Connection, token: str | None) -> bool:
    if not token:
        return False
    row = c.execute("SELECT expires_at FROM sessions WHERE token_hash = ?", (_hash(token),)).fetchone()
    return row is not None and row["expires_at"] > time.time()


def end_session(c: sqlite3.Connection, token: str | None) -> None:
    c.execute("DELETE FROM sessions WHERE token_hash = ?", (_hash(token or ""),))


# --- Guessing and forgery --------------------------------------------------------------


def locked_out(client: str) -> bool:
    recent = [t for t in _failures.get(client, []) if t > time.monotonic() - LOCKOUT_SECONDS]
    if recent:
        _failures[client] = recent
    else:
        _failures.pop(client, None)
    return len(recent) >= MAX_FAILURES


def record_failure(client: str) -> None:
    _failures.setdefault(client, []).append(time.monotonic())


def same_origin(request: Request) -> bool:
    """Browsers always send Origin with a form post, so another site cannot forge one."""
    origin = request.headers.get("origin")
    return origin is not None and urlsplit(origin).netloc == request.headers.get("host")
