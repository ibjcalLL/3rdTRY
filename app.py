"""
AstroTrinity Ultra — Universal AstroSuite Edition (v9.1.1 Stable Release)
Unified Single-File Python Application:
  • Android APK / Desktop Kivy UI: python3 app.py
  • Optional FastAPI Admin OTP Backend: ASTROTRINITY_SERVER=1 python3 app.py

Compatibility:
  • Tested for Android 12–17 (including Redmi 13C 5G / Xiaomi HyperOS)
  • Safe startup error screen + Devanagari font detection
"""
from __future__ import annotations

import os
import re
import time
import math
import hmac
import json
import hashlib
import secrets
import sqlite3
import smtplib
import logging
import traceback
from pathlib import Path
from email.message import EmailMessage
from datetime import datetime, timedelta

APP_NAME = "AstroTrinity Ultra"
APP_SUBTITLE = "UNIVERSAL ASTROSUITE  •  v9.1.1"
APP_VERSION = "9.1.1"
DATA_FILE = "astrotrinity_profile_v9.json"

DEFAULT_ADMIN_LOGIN_ID = "AstroGuru P3"
OTP_EXPIRY_SECONDS = 300
OTP_MAX_ATTEMPTS = 5
OTP_RESEND_SECONDS = 60
SESSION_IDLE_SECONDS = 900
SESSION_MAX_SECONDS = 8 * 60 * 60
LOGIN_MAX_FAILURES = 5
LOGIN_LOCK_SECONDS = 900

DATA_DIR = Path(os.getenv(
    "ASTRO_DATA_DIR",
    str(Path.home() / ".astrotrinity_ultra")
)).expanduser()
DB_PATH = os.getenv("ASTRO_DB_PATH", str(DATA_DIR / "auth.db"))

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("astrotrinity")


# =========================================================
# 1. OPTIONAL FASTAPI ADMIN OTP SERVER MODE
# =========================================================

def get_db() -> sqlite3.Connection:
    database_path = Path(DB_PATH).expanduser()
    database_path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(database_path), timeout=20)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def init_db() -> None:
    with get_db() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS otp_challenges (
            id TEXT PRIMARY KEY,
            stage TEXT NOT NULL,
            otp_hash TEXT NOT NULL,
            created INTEGER NOT NULL,
            expires INTEGER NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            consumed INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS admin_sessions (
            token_hash TEXT PRIMARY KEY,
            created INTEGER NOT NULL,
            expires INTEGER NOT NULL,
            last_seen INTEGER NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS login_limits (
            login_key TEXT PRIMARY KEY,
            failures INTEGER NOT NULL DEFAULT 0,
            locked_until INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event TEXT NOT NULL,
            created INTEGER NOT NULL,
            detail TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_otp_stage ON otp_challenges(stage, created);
        CREATE INDEX IF NOT EXISTS idx_session_expiry ON admin_sessions(expires);
        """)


def audit(event: str, detail: str = "") -> None:
    try:
        with get_db() as db:
            db.execute(
                "INSERT INTO audit_log(event, created, detail) VALUES (?, ?, ?)",
                (event[:100], int(time.time()), detail[:150])
            )
    except Exception:
        logger.exception("Audit write failed")


def required_env(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required server setting: {name}")
    return value


def admin_login_id() -> str:
    return os.getenv("ASTRO_ADMIN_USERNAME", DEFAULT_ADMIN_LOGIN_ID).strip()


def admin_email() -> str:
    value = required_env("ASTRO_ADMIN_EMAIL")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
        raise RuntimeError("Invalid ASTRO_ADMIN_EMAIL setting.")
    return value


def send_email_otp(code: str) -> None:
    message = EmailMessage()
    message["Subject"] = f"{APP_NAME} Admin Verification"
    message["From"] = required_env("ASTRO_SMTP_FROM")
    message["To"] = admin_email()
    message.set_content(
        f"Your {APP_NAME} Admin email verification code is: {code}\n\n"
        "This code expires in five minutes.\n"
        "Do not share this code with anyone."
    )
    host = required_env("ASTRO_SMTP_HOST")
    port = int(os.getenv("ASTRO_SMTP_PORT", "587"))
    username = required_env("ASTRO_SMTP_USERNAME")
    password = required_env("ASTRO_SMTP_PASSWORD")

    with smtplib.SMTP(host, port, timeout=20) as smtp:
        smtp.ehlo()
        smtp.starttls()
        smtp.ehlo()
        smtp.login(username, password)
        smtp.send_message(message)


def otp_digest(challenge_id: str, stage: str, code: str) -> str:
    pepper = required_env("ASTRO_OTP_PEPPER").encode("utf-8")
    message = f"{challenge_id}:{stage}:{code}".encode("utf-8")
    return hmac.new(pepper, message, hashlib.sha256).hexdigest()


def create_otp(stage: str = "email") -> str:
    if stage != "email":
        raise ValueError("Only email OTP is enabled for Admin authentication.")
    now = int(time.time())
    challenge_id = secrets.token_urlsafe(32)
    code = f"{secrets.randbelow(1000000):06d}"
    digest = otp_digest(challenge_id, stage, code)

    with get_db() as db:
        recent = db.execute(
            "SELECT created FROM otp_challenges WHERE stage = ? ORDER BY created DESC LIMIT 1",
            (stage,)
        ).fetchone()
        if recent and now - recent["created"] < OTP_RESEND_SECONDS:
            raise ValueError("Please wait before requesting another OTP.")

        db.execute("UPDATE otp_challenges SET consumed = 1 WHERE stage = ? AND consumed = 0", (stage,))
        db.execute(
            """
            INSERT INTO otp_challenges(id, stage, otp_hash, created, expires, attempts, consumed)
            VALUES (?, ?, ?, ?, ?, 0, 0)
            """,
            (challenge_id, stage, digest, now, now + OTP_EXPIRY_SECONDS)
        )

    try:
        send_email_otp(code)
    except Exception:
        with get_db() as db:
            db.execute("UPDATE otp_challenges SET consumed = 1 WHERE id = ?", (challenge_id,))
        raise
    return challenge_id


def verify_otp(challenge_id: str, stage: str, code: str) -> bool:
    now = int(time.time())
    with get_db() as db:
        row = db.execute(
            "SELECT * FROM otp_challenges WHERE id = ? AND stage = ? AND consumed = 0",
            (challenge_id, stage)
        ).fetchone()
        if not row:
            return False
        if row["expires"] <= now or row["attempts"] >= OTP_MAX_ATTEMPTS:
            db.execute("UPDATE otp_challenges SET consumed = 1 WHERE id = ?", (challenge_id,))
            return False

        db.execute("UPDATE otp_challenges SET attempts = attempts + 1 WHERE id = ?", (challenge_id,))
        supplied = otp_digest(challenge_id, stage, code)
        if not hmac.compare_digest(supplied, row["otp_hash"]):
            return False

        db.execute("UPDATE otp_challenges SET consumed = 1 WHERE id = ?", (challenge_id,))
        return True


def login_key(value: str) -> str:
    return hashlib.sha256(value.strip().lower().encode("utf-8")).hexdigest()


def is_login_locked(key: str) -> bool:
    with get_db() as db:
        row = db.execute("SELECT locked_until FROM login_limits WHERE login_key = ?", (key,)).fetchone()
    return bool(row and row["locked_until"] > int(time.time()))


def record_login_failure(key: str) -> None:
    now = int(time.time())
    with get_db() as db:
        row = db.execute("SELECT failures FROM login_limits WHERE login_key = ?", (key,)).fetchone()
        failures = (row["failures"] if row else 0) + 1
        locked_until = now + LOGIN_LOCK_SECONDS if failures >= LOGIN_MAX_FAILURES else 0
        db.execute(
            """
            INSERT INTO login_limits(login_key, failures, locked_until)
            VALUES (?, ?, ?)
            ON CONFLICT(login_key) DO UPDATE SET
                failures = excluded.failures,
                locked_until = excluded.locked_until
            """,
            (key, failures, locked_until)
        )


def clear_login_failures(key: str) -> None:
    with get_db() as db:
        db.execute("DELETE FROM login_limits WHERE login_key = ?", (key,))


def create_admin_session() -> str:
    token = secrets.token_urlsafe(48)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = int(time.time())
    with get_db() as db:
        db.execute(
            """
            INSERT INTO admin_sessions(token_hash, created, expires, last_seen, revoked)
            VALUES (?, ?, ?, ?, 0)
            """,
            (token_hash, now, now + SESSION_MAX_SECONDS, now)
        )
    return token


def validate_admin_session(authorization: str) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise PermissionError("Admin authentication required.")
    token = authorization[7:].strip()
    if not token:
        raise PermissionError("Invalid Admin session.")
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = int(time.time())

    with get_db() as db:
        row = db.execute(
            "SELECT * FROM admin_sessions WHERE token_hash = ? AND revoked = 0",
            (token_hash,)
        ).fetchone()
        if not row:
            raise PermissionError("Invalid Admin session.")
        if row["expires"] <= now:
            db.execute("UPDATE admin_sessions SET revoked = 1 WHERE token_hash = ?", (token_hash,))
            raise PermissionError("Admin session expired.")
        if now - row["last_seen"] > SESSION_IDLE_SECONDS:
            db.execute("UPDATE admin_sessions SET revoked = 1 WHERE token_hash = ?", (token_hash,))
            raise PermissionError("Admin session expired due to inactivity.")
        db.execute("UPDATE admin_sessions SET last_seen = ? WHERE token_hash = ?", (now, token_hash))
    return token_hash


