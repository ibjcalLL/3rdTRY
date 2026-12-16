"""
AstroTrinity Ultra — Universal AstroSuite Edition (v9.1.2 Stable Release)
Unified Single-File Python Application:
  - Android APK / Desktop Kivy UI: python3 app.py
  - Optional FastAPI Admin OTP Backend: ASTROTRINITY_SERVER=1 python3 app.py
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
APP_SUBTITLE = "UNIVERSAL ASTROSUITE  |  v9.1.2"
APP_VERSION = "9.1.2"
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
def run_server() -> None:
    try:
        from fastapi import FastAPI, HTTPException, Header
        from pydantic import BaseModel, Field
        import uvicorn
    except ImportError as exc:
        raise RuntimeError("Backend requires fastapi, uvicorn and pydantic.") from exc

    init_db()
    api = FastAPI(title=f"{APP_NAME} API", version=APP_VERSION, docs_url=None, redoc_url=None)

    class LoginRequest(BaseModel):
        login_id: str = Field(min_length=1, max_length=100)
        password: str = Field(default="", max_length=256)

    class OTPRequest(BaseModel):
        challenge_id: str = Field(min_length=20, max_length=200)
        code: str = Field(min_length=6, max_length=6)

    @api.get("/health")
    def health():
        return {"status": "online", "application": APP_NAME, "version": APP_VERSION}

    @api.post("/admin/auth/login")
    def admin_login(data: LoginRequest):
        key = login_key(data.login_id)
        if is_login_locked(key):
            audit("admin_login_locked")
            raise HTTPException(status_code=429, detail="Login temporarily locked.")
        if not hmac.compare_digest(data.login_id, admin_login_id()):
            record_login_failure(key)
            audit("admin_login_failed", "invalid_login_id")
            raise HTTPException(status_code=401, detail="Invalid login credentials.")
        clear_login_failures(key)
        try:
            challenge_id = create_otp("email")
        except ValueError as exc:
            raise HTTPException(status_code=429, detail=str(exc))
        except Exception:
            logger.exception("Email OTP delivery failed")
            audit("admin_email_otp_delivery_failed")
            raise HTTPException(status_code=503, detail="Email OTP delivery failed.")
        audit("admin_username_accepted_email_otp_sent")
        return {
            "status": "email_otp_sent",
            "message": "Admin username accepted. Verify the email OTP to complete login.",
            "challenge_id": challenge_id,
            "expires_in": OTP_EXPIRY_SECONDS
        }

    @api.post("/admin/auth/verify-email")
    def verify_email(data: OTPRequest):
        if not re.fullmatch(r"[0-9]{6}", data.code):
            raise HTTPException(status_code=422, detail="OTP must contain exactly six digits.")
        if not verify_otp(data.challenge_id, "email", data.code):
            audit("admin_email_otp_failed")
            raise HTTPException(status_code=401, detail="Invalid or expired email OTP.")
        token = create_admin_session()
        audit("admin_login_success")
        return {
            "status": "authenticated",
            "access_token": token,
            "token_type": "bearer",
            "expires_in": SESSION_MAX_SECONDS,
            "idle_timeout_seconds": SESSION_IDLE_SECONDS
        }

    @api.get("/admin/auth/me")
    def admin_me(authorization: str = Header(default="")):
        try:
            validate_admin_session(authorization)
        except PermissionError as exc:
            raise HTTPException(status_code=401, detail=str(exc))
        return {"authenticated": True, "login_id": admin_login_id(), "role": "super_admin"}

    @api.post("/admin/auth/logout")
    def admin_logout(authorization: str = Header(default="")):
        try:
            token_hash = validate_admin_session(authorization)
        except PermissionError as exc:
            raise HTTPException(status_code=401, detail=str(exc))
        with get_db() as db:
            db.execute("UPDATE admin_sessions SET revoked = 1 WHERE token_hash = ?", (token_hash,))
        audit("admin_logout")
        return {"status": "logged_out"}

    host = os.getenv("ASTRO_API_HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run(api, host=host, port=port)


def detect_unicode_font() -> str | None:
    candidates = [
        "/system/fonts/NotoSansDevanagari-Regular.ttf",
        "/system/fonts/NotoSansDevanagariUI-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansDevanagari-Regular.ttf",
        r"C:\Windows\Fonts\Nirmala.ttf",
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    return None


UNICODE_FONT = detect_unicode_font()

CITY_PRESETS = {
    "Custom Coordinates": None,
    "Kolkata, India (IST +5.5)": ("5.5", "22.5726", "88.3639"),
    "New Delhi, India (IST +5.5)": ("5.5", "28.6139", "77.2090"),
    "Mumbai, India (IST +5.5)": ("5.5", "19.0760", "72.8777"),
    "Bengaluru, India (IST +5.5)": ("5.5", "12.9716", "77.5946"),
    "Chennai, India (IST +5.5)": ("5.5", "13.0827", "80.2707"),
    "Hyderabad, India (IST +5.5)": ("5.5", "17.3850", "78.4867"),
    "Varanasi, India (IST +5.5)": ("5.5", "25.3176", "82.9739"),
    "London, UK (UTC +0.0)": ("0.0", "51.5074", "-0.1278"),
    "New York, USA (EST -5.0)": ("-5.0", "40.7128", "-74.0060"),
    "Tokyo, Japan (JST +9.0)": ("9.0", "35.6762", "139.6503"),
}

SIGNS = [
    "Aries", "Taurus", "Gemini", "Cancer", "Leo", "Virgo",
    "Libra", "Scorpio", "Sagittarius", "Capricorn", "Aquarius", "Pisces"
]
SIGN_CODES = ["ARI", "TAU", "GEM", "CAN", "LEO", "VIR", "LIB", "SCO", "SAG", "CAP", "AQU", "PIS"]
NAKSHATRAS = [
    "Ashwini", "Bharani", "Krittika", "Rohini", "Mrigashira", "Ardra", "Punarvasu",
    "Pushya", "Ashlesha", "Magha", "Purva Phalguni", "Uttara Phalguni", "Hasta",
    "Chitra", "Swati", "Vishakha", "Anuradha", "Jyeshtha", "Mula", "Purva Ashadha",
    "Uttara Ashadha", "Shravana", "Dhanishta", "Shatabhisha", "Purva Bhadrapada",
    "Uttara Bhadrapada", "Revati"
]
PLANETS = ["Sun", "Moon", "Mercury", "Venus", "Mars", "Jupiter", "Saturn", "Rahu", "Ketu"]
CORE_SEVEN = ["Sun", "Moon", "Mercury", "Venus", "Mars", "Jupiter", "Saturn"]

VIMSHOTTARI = [
    ("Ketu", 7), ("Venus", 20), ("Sun", 6), ("Moon", 10), ("Mars", 7),
    ("Rahu", 18), ("Jupiter", 16), ("Saturn", 19), ("Mercury", 17)
]
PLANET_MEANINGS = {
    "Sun": "identity, vitality, purpose and confidence",
    "Moon": "emotions, habits, memory and inner needs",
    "Mercury": "learning, communication and analysis",
    "Venus": "relationships, harmony, beauty and values",
    "Mars": "initiative, courage, drive and assertion",
    "Jupiter": "growth, learning, ethics and opportunity",
    "Saturn": "discipline, responsibility, patience and structure",
    "Rahu": "ambition, worldly curiosity and uncharted growth",
    "Ketu": "detachment, introspection and spiritual synthesis",
}
PALM_LINES = {
    "heart": "Traditionally associated with emotional expression, affection and relationships.",
    "head": "Traditionally associated with thinking style, learning and decision-making.",
    "life": "Traditionally associated with vitality, resilience and major life transitions; it does not predict lifespan.",
    "fate": "Traditionally associated with vocation, direction and the role of external circumstances."
}
TAROT = [
    ("The Fool", "new beginnings, openness and a willingness to explore"),
    ("The Magician", "initiative, resourcefulness and focused action"),
    ("The High Priestess", "intuition, reflection and hidden knowledge"),
    ("The Empress", "creativity, care and abundance"),
    ("The Emperor", "structure, boundaries and leadership"),
    ("The Hierophant", "tradition, teaching and shared values"),
    ("The Lovers", "choices, connection and alignment"),
    ("The Chariot", "determination, direction and self-control"),
    ("Strength", "patience, courage and compassionate confidence"),
    ("The Hermit", "solitude, study and inner guidance"),
    ("Wheel of Fortune", "cycles, change and adaptability"),
    ("Justice", "fairness, accountability and clear judgment"),
    ("The Hanged Man", "a pause, surrender and a different perspective"),
    ("Death", "transition, endings and renewal; not literal death"),
    ("Temperance", "balance, moderation and integration"),
    ("The Devil", "attachments, habits and reclaiming agency"),
    ("The Tower", "disruption, revelation and rebuilding"),
    ("The Star", "hope, renewal and inspiration"),
    ("The Moon", "uncertainty, dreams and careful discernment"),
    ("The Sun", "clarity, joy and vitality"),
    ("Judgement", "reflection, accountability and a new chapter"),
    ("The World", "completion, integration and achievement")
]

SIGN_ELEMENTS = (
    "Fire", "Earth", "Air", "Water", "Fire", "Earth",
    "Air", "Water", "Fire", "Earth", "Air", "Water"
)
ELEMENT_PROFILE = {
    "Fire": {
        "strength": "initiative, courage, visibility and the ability to begin",
        "growth": "patience, pacing and checking a plan before acting",
        "watch": "starting many things quickly or reacting before considering consequences",
        "yantra": "Surya Yantra",
        "mantra": "ॐ घृणिः सूर्याय नमः",
        "roman": "Om Ghrini Suryaya Namah",
    },
    "Earth": {
        "strength": "practical thinking, steadiness, organization and follow-through",
        "growth": "flexibility, experimentation and adapting when circumstances change",
        "watch": "becoming overly cautious, rigid or slow to change direction",
        "yantra": "Shri Ganesh Yantra",
        "mantra": "ॐ गं गणपतये नमः",
        "roman": "Om Gam Ganapataye Namah",
    },
    "Air": {
        "strength": "communication, learning, analysis and exchanging ideas",
        "growth": "grounding ideas in consistent action and completing tasks",
        "watch": "overthinking, distraction or too many competing ideas",
        "yantra": "Saraswati Yantra",
        "mantra": "ॐ ऐं सरस्वत्यै नमः",
        "roman": "Om Aim Saraswatyai Namah",
    },
            "Water": {
        "strength": "empathy, intuition, emotional awareness and relationship sensitivity",
        "growth": "clear boundaries, emotional steadiness and expressing needs directly",
        "watch": "absorbing other people's stress or delaying decisions because of emotion",
        "yantra": "Chandra Yantra",
        "mantra": "ॐ सोम सोमाय नमः",
        "roman": "Om Som Somaya Namah",
    },
}

NUMBER_MEANINGS = {
    1: "initiative, independence and leadership",
    2: "cooperation, sensitivity and balance",
    3: "creativity, expression and sociability",
    4: "structure, reliability and steady effort",
    5: "adaptability, freedom and exploration",
    6: "care, responsibility and harmony",
    7: "analysis, reflection and spiritual inquiry",
    8: "ambition, organization and material mastery",
    9: "compassion, completion and broad perspective",
    11: "intuition and inspiration (Master Number)",
    22: "large-scale building and practical vision (Master Number)",
    33: "service, compassion and teaching (Master Number)",
}

NUMBER_PROFILE = {
    1: ("initiative and leadership", "patience and listening", "acting alone or too quickly", "Surya Yantra", "ॐ घृणिः सूर्याय नमः", "Om Ghrini Suryaya Namah"),
    2: ("cooperation and sensitivity", "confidence and clear boundaries", "indecision or taking things too personally", "Chandra Yantra", "ॐ सोम सोमाय नमः", "Om Som Somaya Namah"),
    3: ("creativity and expression", "focus and finishing what is started", "scattered effort or overpromising", "Guru Yantra", "ॐ बृं बृहस्पतये नमः", "Om Brim Brihaspataye Namah"),
    4: ("structure and reliability", "flexibility and openness to change", "rigidity or resisting new approaches", "Shri Ganesh Yantra", "ॐ गं गणपतये नमः", "Om Gam Ganapataye Namah"),
    5: ("adaptability and curiosity", "consistency and routine", "restlessness or frequent changes of direction", "Budh Yantra", "ॐ बुं बुधाय नमः", "Om Bum Budhaya Namah"),
    6: ("care, responsibility and harmony", "self-care and balanced boundaries", "taking on too much responsibility", "Shukra Yantra", "ॐ शुं शुक्राय नमः", "Om Shum Shukraya Namah"),
    7: ("analysis, reflection and inquiry", "sharing ideas and staying connected", "overthinking or withdrawing", "Ketu Yantra", "ॐ कें केतवे नमः", "Om Kem Ketave Namah"),
    8: ("organization, ambition and management", "patience and balanced priorities", "excessive pressure, control or work focus", "Shani Yantra", "ॐ शं शनैश्चराय नमः", "Om Sham Shanaishcharaya Namah"),
    9: ("compassion and broad perspective", "personal boundaries and practical planning", "giving too much or leaving tasks unfinished", "Mangal Yantra", "ॐ अं अंगारकाय नमः", "Om Ang Angarakaya Namah"),
    11: ("intuition and inspiration", "grounding inspiration in daily routines", "sensitivity or mental overload", "Saraswati Yantra", "ॐ ऐं सरस्वत्यै नमः", "Om Aim Saraswatyai Namah"),
    22: ("large-scale vision and practical building", "delegation and manageable steps", "taking on too much at once", "Shri Ganesh Yantra", "ॐ गं गणपतये नमः", "Om Gam Ganapataye Namah"),
    33: ("service, compassion and teaching", "self-care and realistic limits", "neglecting personal needs while helping others", "Guru Yantra", "ॐ बृं बृहस्पतये नमः", "Om Brim Brihaspataye Namah"),
}

PALM_GROWTH_NOTES = {
    "heart": "emotional expression and relationship communication",
    "head": "decision-making, concentration and thought organization",
    "life": "energy management and sustainable routines (not lifespan)",
    "fate": "career direction, planning and adapting to circumstances",
}

def norm360(x: float) -> float:
    return x % 360.0


def sign_of(lon: float) -> str:
    idx = int(norm360(lon) // 30)
    return f"[{SIGN_CODES[idx]}] {SIGNS[idx]}"


def deg_text(value: float) -> str:
    value = norm360(value)
    d = int(value)
    m = int((value - d) * 60)
    return f"{d:02d}° {m:02d}'"


def normalize_date_str(raw: str) -> str:
    cleaned = raw.strip().replace("/", "-")
    if len(cleaned) == 8 and cleaned.isdigit():
        if int(cleaned[:4]) > 1800:
            cleaned = f"{cleaned[:4]}-{cleaned[4:6]}-{cleaned[6:8]}"
        else:
            cleaned = f"{cleaned[4:8]}-{cleaned[2:4]}-{cleaned[0:2]}"
    parts = [p.strip() for p in cleaned.split("-")]
    if len(parts) != 3:
        raise ValueError("Enter date as YYYY-MM-DD (e.g. 1990-01-15).")
    if len(parts[0]) == 4:
        year, month, day = int(parts[0]), int(parts[1]), int(parts[2])
    else:
        day, month, year = int(parts[0]), int(parts[1]), int(parts[2])
    return datetime(year, month, day).strftime("%Y-%m-%d")


def normalize_time_str(raw: str) -> str:
    parts = [p.strip() for p in raw.strip().split(":")]
    if len(parts) not in (2, 3):
        raise ValueError("Enter time as 24-hour HH:MM (e.g. 14:30).")
    hour, minute = int(parts[0]), int(parts[1])
    return datetime(2000, 1, 1, hour, minute).strftime("%H:%M")


def julian_day(dt: datetime) -> float:
    y, m = dt.year, dt.month
    day = dt.day + (dt.hour + (dt.minute + dt.second / 60.0) / 60.0) / 24.0
    if m <= 2:
        y -= 1
        m += 12
    a = y // 100
    b = 2 - a + a // 4
    return int(365.25 * (y + 4716)) + int(30.6001 * (m + 1)) + day + b - 1524.5


def solve_kepler(mean_anomaly: float, eccentricity: float) -> float:
    e = mean_anomaly
    for _ in range(12):
        denom = 1.0 - eccentricity * math.cos(e)
        if abs(denom) < 1e-12:
            break
        delta = (e - eccentricity * math.sin(e) - mean_anomaly) / denom
        e -= delta
        if abs(delta) < 1e-8:
            break
    return e


ORBIT = {
    "Mercury": (48.3313, 3.24587, 7.0047, 0.00500, 29.1241, 1.01444, 0.387098, 0.000000, 0.205635, 0.000000, 168.6562, 4.0923344368),
    "Venus": (76.6799, 1.0, 3.3946, 0.00100, 54.8910, 1.38374, 0.723330, 0.000000, 0.006773, 0.000000, 48.0052, 1.6021302244),
    "Earth": (0.0, 0.0, 0.0, 0.0, 102.9373, 0.32327364, 1.000000, 0.0, 0.016709, -0.000042, 100.46435, 0.985609101),
    "Mars": (49.5574, 2.11081, 1.8497, -0.00060, 286.5016, 2.92961, 1.523688, 0.000000, 0.093405, 0.000000, 19.3730, 0.5240207766),
    "Jupiter": (100.4542, 1.01053, 1.3030, -0.00500, 273.8777, 1.64505, 5.20256, 0.000000, 0.048498, 0.000000, 20.0202, 0.0830853001),
    "Saturn": (113.6634, 2.38980, 2.4886, -0.00300, 339.3939, 2.97661, 9.55475, 0.000000, 0.055546, 0.000000, 317.0207, 0.0334442282),
}


def heliocentric_xyz(name: str, centuries: float, days: float) -> tuple[float, float, float]:
    row = ORBIT[name]
    node = math.radians(row[0] + row[1] * centuries)
    inc = math.radians(row[2] + row[3] * centuries)
    peri = math.radians(row[4] + row[5] * centuries)
    semi_a = row[6] + row[7] * centuries
    ecc = row[8] + row[9] * centuries
    mean_anom = math.radians(norm360(row[10] + row[11] * days))
    ecc_anom = solve_kepler(mean_anom, ecc)
    xv = semi_a * (math.cos(ecc_anom) - ecc)
    yv = semi_a * math.sqrt(max(0.0, 1.0 - ecc * ecc)) * math.sin(ecc_anom)
    true_anom = math.atan2(yv, xv)
    radius = math.hypot(xv, yv)
    xh = radius * (math.cos(node) * math.cos(true_anom + peri) - math.sin(node) * math.sin(true_anom + peri) * math.cos(inc))
    yh = radius * (math.sin(node) * math.cos(true_anom + peri) + math.cos(node) * math.sin(true_anom + peri) * math.cos(inc))
    zh = radius * math.sin(true_anom + peri) * math.sin(inc)
    return xh, yh, zh


def planetary_longitudes(dt_utc: datetime) -> dict[str, float]:
    jd = julian_day(dt_utc)
    days = jd - 2451545.0
    centuries = days / 36525.0
    earth = heliocentric_xyz("Earth", centuries, days)
    result: dict[str, float] = {}
    for planet in ("Mercury", "Venus", "Mars", "Jupiter", "Saturn"):
        px, py, _ = heliocentric_xyz(planet, centuries, days)
        gx, gy = px - earth[0], py - earth[1]
        result[planet] = norm360(math.degrees(math.atan2(gy, gx)))
    result["Sun"] = norm360(math.degrees(math.atan2(-earth[1], -earth[0])))

    mean_lon = norm360(218.316 + 13.176396 * days)
    moon_anom = math.radians(norm360(134.963 + 13.064993 * days))
    sun_anom = math.radians(norm360(357.529 + 0.98560028 * days))
    elong = math.radians(norm360(297.850 + 12.190749 * days))
    arg_lat = math.radians(norm360(93.272 + 13.229350 * days))
    moon = (
        mean_lon
        + 6.289 * math.sin(moon_anom)
        + 1.274 * math.sin(2 * elong - moon_anom)
        + 0.658 * math.sin(2 * elong)
        + 0.214 * math.sin(2 * moon_anom)
        - 0.186 * math.sin(sun_anom)
        - 0.114 * math.sin(2 * arg_lat)
    )
    result["Moon"] = norm360(moon)

    rahu = norm360(125.04452 - 1934.136261 * centuries + 0.0020708 * centuries * centuries)
    result["Rahu"] = rahu
    result["Ketu"] = norm360(rahu + 180.0)
    return result


def lahiri_ayanamsa(dt_utc: datetime) -> float:
    years = (julian_day(dt_utc) - 2451545.0) / 365.2425
    return 23.85675 + years * (50.290966 / 3600.0)


def ascendant_longitude(dt_utc: datetime, latitude: float, longitude: float) -> float:
    jd = julian_day(dt_utc)
    centuries = (jd - 2451545.0) / 36525.0
    gmst = norm360(
        280.46061837
        + 360.98564736629 * (jd - 2451545.0)
        + 0.000387933 * centuries * centuries
        - (centuries * centuries * centuries) / 38710000.0
    )
    lst = math.radians(norm360(gmst + longitude))
    eps = math.radians(23.439291 - 0.0130042 * centuries)
    lat = math.radians(max(-66.0, min(66.0, latitude)))
    y = -math.cos(lst)
    x = math.sin(lst) * math.cos(eps) + math.tan(lat) * math.sin(eps)
    return norm360(math.degrees(math.atan2(y, x)))


def nakshatra_info(moon_sidereal: float) -> tuple[str, int, float]:
    span = 360.0 / 27.0
    idx = int(norm360(moon_sidereal) / span)
    within = (norm360(moon_sidereal) - idx * span) / span
    return NAKSHATRAS[idx], idx, within


def vimshottari_start(moon_sidereal: float) -> tuple[str, str, float]:
    name, idx, fraction = nakshatra_info(moon_sidereal)
    lord, years = VIMSHOTTARI[idx % 9]
    balance = years * (1.0 - fraction)
    return name, lord, balance


def calculate_chart(birth_date: str, birth_time: str, timezone_hours: float, latitude: float, longitude: float) -> dict:
    local = datetime.strptime(f"{birth_date} {birth_time}", "%Y-%m-%d %H:%M")
    utc = local - timedelta(hours=float(timezone_hours))
    tropical = planetary_longitudes(utc)
    ayan = lahiri_ayanamsa(utc)
    sidereal = {k: norm360(v - ayan) for k, v in tropical.items()}
    asc_tropical = ascendant_longitude(utc, latitude, longitude)
    asc_sidereal = norm360(asc_tropical - ayan)
    moon_nak, dasha_lord, dasha_balance = vimshottari_start(sidereal["Moon"])
    return {
        "utc": utc,
        "tropical": tropical,
        "sidereal": sidereal,
        "ayanamsa": ayan,
        "asc_tropical": asc_tropical,
        "asc_sidereal": asc_sidereal,
        "nakshatra": moon_nak,
        "dasha_lord": dasha_lord,
        "dasha_balance": dasha_balance,
    }


def reduce_number(n: int) -> int:
    while n > 9 and n not in (11, 22, 33):
        n = sum(int(c) for c in str(n))
    return n


def numerology_date(date_string: str) -> int:
    normalized = normalize_date_str(date_string)
    digits = [int(c) for c in normalized if c.isdigit()]
    return reduce_number(sum(digits))


def letter_value(ch: str) -> int:
    if not ("A" <= ch.upper() <= "Z"):
        return 0
    return (ord(ch.upper()) - ord("A")) % 9 + 1


def numerology_name(name: str) -> dict[str, int]:
    cleaned = [c for c in name if "A" <= c.upper() <= "Z"]
    if not cleaned:
        raise ValueError("Enter at least one Latin letter (A-Z) for name numerology.")
    vals = [letter_value(c) for c in cleaned]
    vowels = [letter_value(c) for c in cleaned if c.upper() in "AEIOU"]
    consonants = [letter_value(c) for c in cleaned if c.upper() not in "AEIOU"]
    return {
        "expression": reduce_number(sum(vals)),
        "soul": reduce_number(sum(vowels)) if vowels else 0,
        "personality": reduce_number(sum(consonants)) if consonants else 0,
    }


def element_counts(longitudes: dict[str, float]) -> dict[str, int]:
    counts = {name: 0 for name in ("Fire", "Earth", "Air", "Water")}
    for planet in CORE_SEVEN:
        sign_index = int(norm360(longitudes[planet]) // 30)
        counts[SIGN_ELEMENTS[sign_index]] += 1
    return counts


def format_mantra(devanagari: str, roman: str) -> str:
    if UNICODE_FONT:
        return f"{devanagari} ({roman})"
    return f"{roman} [Sanskrit: {devanagari}]"


def build_comparative_findings(chart: dict, profile: dict, palm_observations: dict | None = None) -> dict:
    """Build a concise, practical synthesis from symbolic chart and numerology inputs."""
    palm_observations = palm_observations or {}
    vedic_counts = element_counts(chart["sidereal"])
    western_counts = element_counts(chart["tropical"])
    vedic_top = max(vedic_counts, key=vedic_counts.get)
    vedic_low = min(vedic_counts, key=vedic_counts.get)
    western_top = max(western_counts, key=western_counts.get)
    western_low = min(western_counts, key=western_counts.get)

    life_path = numerology_date(profile["date"])
    number_data = NUMBER_PROFILE.get(life_path, NUMBER_PROFILE[1])
    name = str(profile.get("name", "")).strip()
    try:
        name_numbers = numerology_name(name) if name else None
    except ValueError:
        name_numbers = None

    strong = [
        f"Vedic chart's strongest symbolic element is {vedic_top} ({vedic_counts[vedic_top]}/7 core planets): {ELEMENT_PROFILE[vedic_top]['strength']}.",
        f"Numerology Life Path {life_path} highlights {number_data[0]}.",
    ]
    if western_top == vedic_top:
        strong.append(f"Vedic and Western element balances both emphasize {vedic_top}, suggesting a consistent symbolic theme.")
    else:
        strong.append(f"Western chart emphasizes {western_top}; use this as a complementary perspective to the Vedic {vedic_top} emphasis.")
    if name_numbers:
        strong.append(
            "Name numerology (symbolic): Expression "
            f"{name_numbers['expression']}, Soul {name_numbers['soul']}, "
            f"Personality {name_numbers['personality']}."
        )

    weak = [
        f"Vedic chart's least represented element is {vedic_low} ({vedic_counts[vedic_low]}/7): practice {ELEMENT_PROFILE[vedic_low]['growth']}.",
        f"Western chart's least represented element is {western_low} ({western_counts[western_low]}/7): develop {ELEMENT_PROFILE[western_low]['growth']}.",
        f"Life Path {life_path} growth focus: {number_data[1]}.",
    ]
    for key, observation in palm_observations.items():
        if key in PALM_GROWTH_NOTES and observation:
            weak.append(
                f"Palmistry reflection for {key} line ({observation}): "
                f"give attention to {PALM_GROWTH_NOTES[key]}."
            )

    problems = [
        f"Potential Vedic-chart watch-point: {ELEMENT_PROFILE[vedic_low]['watch']}.",
        f"Potential Western-chart watch-point: {ELEMENT_PROFILE[western_low]['watch']}.",
        f"Numerology watch-point: {number_data[2]}.",
    ]
    if vedic_top == western_top:
        problems.append(
            f"The repeated {vedic_top} emphasis may become unbalanced if its strengths are used without enough attention to the growth areas above."
        )
    if name_numbers:
        problems.append(
            "Name numerology is a reflective tradition, not a factual assessment; avoid using it as the sole basis for important decisions."
        )

    remedies = [
        f"{ELEMENT_PROFILE[vedic_low]['yantra']}: use as a traditional focus for strengthening {vedic_low} qualities; pair the reflection with practical steps such as {ELEMENT_PROFILE[vedic_low]['growth']}.",
        f"Mantra: {format_mantra(ELEMENT_PROFILE[vedic_low]['mantra'], ELEMENT_PROFILE[vedic_low]['roman'])}.",
        f"{number_data[3]}: traditional numerology-associated yantra for Life Path {life_path}; treat it as a meditation aid, not a guaranteed remedy.",
        f"Mantra: {format_mantra(number_data[4], number_data[5])}.",
        "Practical remedy: choose one growth action from the report, practise it consistently for a week, and review the result.",
    ]
    if western_low != vedic_low:
        remedies.append(
            f"Optional complementary reflection: {ELEMENT_PROFILE[western_low]['yantra']} and "
            f"{format_mantra(ELEMENT_PROFILE[western_low]['mantra'], ELEMENT_PROFILE[western_low]['roman'])}."
        )

    return {
        "strong": strong,
        "weak": weak,
        "problems": problems,
        "remedies": remedies,
        "vedic_counts": vedic_counts,
        "western_counts": western_counts,
        "life_path": life_path,
    }


def run_android() -> None:
    from kivy.app import App
    from kivy.metrics import dp
    from kivy.core.window import Window
    from kivy.utils import get_color_from_hex, platform as kivy_platform
    from kivy.uix.boxlayout import BoxLayout
    from kivy.uix.scrollview import ScrollView
    from kivy.uix.label import Label
    from kivy.uix.button import Button
    from kivy.uix.textinput import TextInput
    from kivy.uix.spinner import Spinner
    from kivy.uix.popup import Popup
    from kivy.uix.image import Image
    from kivy.uix.tabbedpanel import TabbedPanel, TabbedPanelItem

    def sp(val: float) -> float:
        return dp(val)

    def make_label(text: str, size: float = 15, color: str = "#E9E7F5", height: float | None = None, bold: bool = False) -> Label:
        kwargs = {"font_name": UNICODE_FONT} if UNICODE_FONT else {}
        lbl = Label(
            text=text,
            font_size=sp(size),
            color=get_color_from_hex(color),
            halign="left",
            valign="middle",
            size_hint_y=None,
            height=dp(height or max(34, size * 2.15)),
            bold=bold,
            **kwargs
        )
        lbl.bind(size=lambda inst, val: setattr(inst, "text_size", (val[0], None)))
        return lbl

    class AstroTrinityUltraApp(App):
        def build(self):
            try:
                return self._build_ui()
            except Exception:
                err = traceback.format_exc()
                box = BoxLayout(orientation="vertical", padding=dp(12))
                lbl = Label(text=f"Startup Error:\n{err}", halign="left", valign="top")
                lbl.bind(size=lambda inst, val: setattr(inst, "text_size", val))
                box.add_widget(lbl)
                return box

        def _build_ui(self):
            self.title = f"{APP_NAME} v{APP_VERSION}"
            Window.clearcolor = get_color_from_hex("#0E0E1C")
            Window.softinput_mode = "below_target"
            if kivy_platform not in ("android", "ios"):
                Window.size = (430, 840)

            self.profile = self.load_profile()
            self.chart_result = None
            self.palm_observations: dict[str, str] = {}

            self.root_box = BoxLayout(orientation="vertical", padding=dp(8), spacing=dp(6))

            header = BoxLayout(
                orientation="horizontal",
                size_hint_y=None,
                height=dp(76),
                spacing=dp(10),
                padding=[dp(4), dp(4), dp(4), dp(4)]
            )
            logo_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logo.png")
            if os.path.isfile(logo_path):
                logo = Image(
                    source=logo_path,
                    size_hint=(None, 1),
                    width=dp(68),
                    allow_stretch=True,
                    keep_ratio=True
                )
                header.add_widget(logo)
            title_box = BoxLayout(orientation="vertical", spacing=dp(2))
            title_lbl = Label(
                text=APP_NAME.upper(),
                font_size=sp(18),
                bold=True,
                color=get_color_from_hex("#F5CE7A"),
                halign="center",
                valign="middle"
            )
            sub_lbl = Label(
                text=APP_SUBTITLE,
                font_size=sp(10),
                color=get_color_from_hex("#B5B0D4"),
                halign="center",
                valign="middle"
            )
            title_box.add_widget(title_lbl)
            title_box.add_widget(sub_lbl)
            header.add_widget(title_box)
            self.root_box.add_widget(header)

            tab_width = max(dp(96), Window.width / 3.8)
            tabs = TabbedPanel(
                do_default_tab=False,
                tab_width=tab_width,
                tab_height=dp(42),
                background_color=get_color_from_hex("#1D1B30")
            )
            for name, builder in [
                ("Dashboard", self.dashboard_tab),
                ("Birth Chart", self.chart_tab),
                ("Numerology", self.numerology_tab),
                ("Palmistry", self.palm_tab),
                ("Tarot", self.tarot_tab),
                ("Match", self.compatibility_tab),
                ("Reports", self.reports_tab),
                ("Safety", self.safety_tab),
            ]:
                item = TabbedPanelItem(text=name, font_size=sp(12), bold=True)
                item.add_widget(builder())
                tabs.add_widget(item)

            self.root_box.add_widget(tabs)
            self.root_box.add_widget(make_label("Offline Private Workspace • For Personal Reflection Only", 10, "#8E8AA8", 22))
            return self.root_box

        def load_profile(self) -> dict[str, str]:
            defaults = {
                "name": "",
                "date": "1990-01-01",
                "time": "12:00",
                "tz": "5.5",
                "lat": "22.5726",
                "lon": "88.3639"
            }
            try:
                path = os.path.join(self.user_data_dir, DATA_FILE)
                with open(path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    defaults.update({k: str(v) for k, v in loaded.items() if k in defaults})
                return defaults
            except (OSError, ValueError, TypeError):
                return defaults

        def save_profile(self) -> None:
            os.makedirs(self.user_data_dir, exist_ok=True)
            path = os.path.join(self.user_data_dir, DATA_FILE)
            tmp_path = path + ".tmp"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(self.profile, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, path)

        def read_dashboard_profile(self) -> dict[str, str]:
            fields = getattr(self, "dashboard_fields", {})
            if not fields:
                return dict(self.profile)
            candidate = {key: widget.text.strip() for key, widget in fields.items()}
            candidate["date"] = normalize_date_str(candidate["date"])
            candidate["time"] = normalize_time_str(candidate["time"])
            timezone = float(candidate["tz"])
            latitude = float(candidate["lat"])
            longitude = float(candidate["lon"])
            if not all(math.isfinite(v) for v in (timezone, latitude, longitude)):
                raise ValueError("Timezone and coordinates must be valid numbers.")
            if not -14.0 <= timezone <= 14.0:
                raise ValueError("Timezone offset must be between -14 and +14.")
            if not -90.0 <= latitude <= 90.0:
                raise ValueError("Latitude must be between -90 and +90.")
            if not -180.0 <= longitude <= 180.0:
                raise ValueError("Longitude must be between -180 and +180.")
            fields["date"].text = candidate["date"]
            fields["time"].text = candidate["time"]
            return candidate

        def panel(self) -> tuple[BoxLayout, BoxLayout]:
            box = BoxLayout(orientation="vertical", spacing=dp(8), padding=dp(10))
            scroll = ScrollView(bar_width=dp(4))
            content = BoxLayout(orientation="vertical", spacing=dp(8), size_hint_y=None)
            content.bind(minimum_height=content.setter("height"))
            scroll.add_widget(content)
            box.add_widget(scroll)
            return box, content

        def add_heading(self, parent: BoxLayout, text: str) -> None:
            parent.add_widget(make_label(text, 17, "#F5CE7A", 38, True))

        def add_field(self, parent: BoxLayout, label: str, key: str, hint: str = "") -> TextInput:
            parent.add_widget(make_label(label, 12, "#C9C4DD", 24))
            field = TextInput(
                text=str(self.profile.get(key, "")),
                hint_text=hint,
                multiline=False,
                size_hint_y=None,
                height=dp(46),
                font_size=sp(16),
                padding=[dp(12), dp(11)],
                background_normal="",
                background_color=get_color_from_hex("#222038"),
                foreground_color=get_color_from_hex("#FFFFFF"),
                hint_text_color=get_color_from_hex("#86819E"),
                cursor_color=get_color_from_hex("#F5CE7A"),
            )
            parent.add_widget(field)
            return field

        def add_button(self, parent: BoxLayout, text: str, callback, bg_hex: str = "#5D488A") -> Button:
            btn = Button(
                text=text,
                size_hint_y=None,
                height=dp(48),
                font_size=sp(14),
                background_normal="",
                background_color=get_color_from_hex(bg_hex),
                color=get_color_from_hex("#FFFFFF"),
                bold=True,
            )
            btn.bind(on_release=callback)
            parent.add_widget(btn)
            return btn

        def show_text_popup(self, title: str, text: str) -> None:
            body = BoxLayout(orientation="vertical", padding=dp(12), spacing=dp(10))
            scroll = ScrollView(bar_width=dp(5))
            kwargs = {"font_name": UNICODE_FONT} if UNICODE_FONT else {}
            lbl = Label(
                text=text,
                size_hint_y=None,
                halign="left",
                valign="top",
                color=get_color_from_hex("#F2F0FA"),
                font_size=sp(14),
                **kwargs
            )
            lbl.bind(width=lambda inst, val: setattr(inst, "text_size", (val, None)))
            lbl.bind(texture_size=lambda inst, val: setattr(inst, "height", val[1]))
            scroll.add_widget(lbl)
            body.add_widget(scroll)
            close = Button(
                text="CLOSE",
                size_hint_y=None,
                height=dp(46),
                background_normal="",
                background_color=get_color_from_hex("#5D488A"),
                bold=True
            )
            body.add_widget(close)
            pop = Popup(title=title, content=body, size_hint=(0.94, 0.88))
            close.bind(on_release=pop.dismiss)
            pop.open()

        def toast(self, message: str) -> None:
            self.show_text_popup(APP_NAME, message)

        def dashboard_tab(self) -> BoxLayout:
            box, c = self.panel()
            self.add_heading(c, "Cosmic Birth Profile")
            c.add_widget(make_label("Enter your birth details or select a city preset below for instant coordinates.", 13, height=46))

            c.add_widget(make_label("Quick City Preset", 12, "#C9C4DD", 24))
            city_spinner = Spinner(
                text="Select City Preset (Optional)",
                values=tuple(CITY_PRESETS.keys()),
                size_hint_y=None,
                height=dp(44),
                background_normal="",
                background_color=get_color_from_hex("#2C2947"),
                color=get_color_from_hex("#F5CE7A")
            )
            c.add_widget(city_spinner)

            self.dashboard_fields = {
                "name": self.add_field(c, "Full Name", "name", "Enter your full name"),
                "date": self.add_field(c, "Birth Date (YYYY-MM-DD)", "date", "1990-01-01"),
                "time": self.add_field(c, "Birth Time (24-Hour HH:MM)", "time", "12:00"),
                "tz": self.add_field(c, "UTC Offset (India = 5.5)", "tz", "5.5"),
                "lat": self.add_field(c, "Latitude (North Positive)", "lat", "22.5726"),
                "lon": self.add_field(c, "Longitude (East Positive)", "lon", "88.3639"),
            }

            def apply_city(_, selected_city: str):
                coords = CITY_PRESETS.get(selected_city)
                if coords:
                    self.dashboard_fields["tz"].text = coords[0]
                    self.dashboard_fields["lat"].text = coords[1]
                    self.dashboard_fields["lon"].text = coords[2]

            city_spinner.bind(text=apply_city)

            def save(_):
                try:
                    self.profile = self.read_dashboard_profile()
                    self.save_profile()
                    self.toast("Birth profile saved securely on your device.")
                except Exception as exc:
                    self.toast(f"Please check your inputs:\n{exc}")

            self.add_button(c, "SAVE BIRTH PROFILE", save, "#3D6E5C")
            self.add_button(c, "QUICK VEDIC BIRTH CHART", lambda *_: self.calculate_and_show(), "#5D488A")
            self.add_button(c, "GENERATE FULL COMPARATIVE REPORT", lambda *_: self.report("Vedic"), "#784B84")
            return box

        def calculate_and_show(self) -> None:
            try:
                p = self.read_dashboard_profile()
                self.profile = p
                chart = calculate_chart(p["date"], p["time"], float(p["tz"]), float(p["lat"]), float(p["lon"]))
                self.chart_result = chart
                self.show_text_popup("Your Vedic Birth Chart", build_chart_text(chart, "Vedic"))
            except Exception as exc:
                self.toast(f"Could not calculate chart:\n{exc}")

        def chart_tab(self) -> BoxLayout:
            box, c = self.panel()
            self.add_heading(c, "Vedic & Western Birth Charts")
            c.add_widget(make_label("Uses your Dashboard birth profile. Switch between Sidereal (Vedic Lahiri) and Tropical (Western).", 13, height=52))
            mode = Spinner(
                text="Vedic",
                values=("Vedic", "Western"),
                size_hint_y=None,
                height=dp(44),
                background_normal="",
                background_color=get_color_from_hex("#2C2947")
            )
            c.add_widget(mode)
            self.add_button(c, "CALCULATE PLANETARY POSITIONS", lambda *_: self.chart_action(mode.text))
            self.add_button(c, "PLANETARY SYMBOLISM GUIDE", lambda *_: self.planet_explanations(), "#3B4A75")
            return box

        def chart_action(self, mode: str) -> None:
            try:
                p = self.read_dashboard_profile()
                self.profile = p
                chart = calculate_chart(p["date"], p["time"], float(p["tz"]), float(p["lat"]), float(p["lon"]))
                self.chart_result = chart
                self.show_text_popup(f"{mode} Birth Chart", build_chart_text(chart, mode))
            except Exception as exc:
                self.toast(f"Chart error: {exc}")

        def planet_explanations(self) -> None:
            text = "\n\n".join(f"• {p}: {meaning}." for p, meaning in PLANET_MEANINGS.items())
            self.show_text_popup("Traditional Planetary Symbolism", text)

        def numerology_tab(self) -> BoxLayout:
            box, c = self.panel()
            self.add_heading(c, "Pythagorean Numerology Studio")
            name = self.add_field(c, "Full Name (Latin Alphabet A–Z)", "name", "Enter full name")
            birth = self.add_field(c, "Birth Date (YYYY-MM-DD or DD-MM-YYYY)", "date", "1990-01-01")

            def calc(_):
                try:
                    n = numerology_name(name.text)
                    life = numerology_date(birth.text)
                    txt = (
                        f"Life Path Number: {life}\n"
                        f"Theme: {NUMBER_MEANINGS.get(life, '')}\n\n"
                        f"Expression / Destiny: {n['expression']}\n"
                        f"Theme: {NUMBER_MEANINGS.get(n['expression'], '')}\n\n"
                        f"Soul Urge (Vowels): {n['soul']} — {NUMBER_MEANINGS.get(n['soul'], 'Inner drive')}\n\n"
                        f"Personality (Consonants): {n['personality']} — {NUMBER_MEANINGS.get(n['personality'], 'Outer expression')}\n\n"
                        "Method: Pythagorean A–Z mapping; Master Numbers 11, 22, and 33 are preserved."
                    )
                    self.show_text_popup("Numerology Profile", txt)
                except Exception as exc:
                    self.toast(f"Check your name and birth date:\n{exc}")

            self.add_button(c, "CALCULATE NUMEROLOGY PROFILE", calc)
            return box

        def palm_tab(self) -> BoxLayout:
            box, c = self.panel()
            self.add_heading(c, "Guided Palmistry Reflection")
            c.add_widget(make_label("Select your visual observations for the four major lines. Selected traits feed directly into your Comparative Report.", 13, height=64))
            choices = {}
            for key, title in [("heart", "Heart Line"), ("head", "Head Line"), ("life", "Life Line"), ("fate", "Fate Line")]:
                c.add_widget(make_label(title, 13, "#F5CE7A", 24, True))
                choices[key] = Spinner(
                    text="Select observation",
                    values=("clear / deep", "faint", "curved", "straight", "broken / fragmented", "not sure"),
                    size_hint_y=None,
                    height=dp(42),
                    background_normal="",
                    background_color=get_color_from_hex("#2C2947")
                )
                c.add_widget(choices[key])

            def interpret(_):
                self.palm_observations = {key: spinner.text for key, spinner in choices.items()}
                parts = [f"• {key.title()} Line ({spinner.text}): {PALM_LINES[key]}" for key, spinner in choices.items()]
                self.show_text_popup(
                    "Traditional Palmistry Notes",
                    "\n\n".join(parts)
                    + "\n\nNote: Palmistry is symbolic and does not determine lifespan or medical outcomes. Your selections are saved for your next Comparative Report."
                )

            self.add_button(c, "SAVE & VIEW PALMISTRY NOTES", interpret)
            return box

        def tarot_tab(self) -> BoxLayout:
            box, c = self.panel()
            self.add_heading(c, "Major Arcana Tarot Reflection")
            c.add_widget(make_label("Draw cards for mindful self-reflection using cryptographic randomness.", 13, height=46))
            question = TextInput(
                hint_text="Optional reflection prompt or focus area",
                multiline=True,
                size_hint_y=None,
                height=dp(84),
                padding=[dp(10), dp(10)],
                background_normal="",
                background_color=get_color_from_hex("#222038"),
                foreground_color=get_color_from_hex("#FFFFFF"),
                hint_text_color=get_color_from_hex("#86819E")
            )
            c.add_widget(question)

            def draw(_):
                card, meaning = secrets.choice(TAROT)
                self.show_text_popup(
                    f"Single Card: {card}",
                    f"Symbolic Theme: {meaning}.\n\n"
                    f"Reflection Prompt: How can you apply this energy constructively today?\n\n"
                    f"Focus: {question.text.strip() or 'General Reflection'}"
                )

            def three(_):
                pool = list(TAROT)
                cards: list[tuple[str, str]] = []
                for _ in range(3):
                    chosen = secrets.choice(pool)
                    pool.remove(chosen)
                    cards.append(chosen)
                labels = ["1. Past / Context", "2. Present / Focus", "3. Emerging Direction"]
                text = "\n\n".join(f"{labels[i]} — {cards[i][0]}\n{cards[i][1]}." for i in range(3))
                self.show_text_popup("Three-Card Spread", text)

            self.add_button(c, "DRAW SINGLE TAROT CARD", draw)
            self.add_button(c, "DRAW THREE-CARD SPREAD", three, "#3B4A75")
            return box

        def compatibility_tab(self) -> BoxLayout:
            box, c = self.panel()
            self.add_heading(c, "Life Path Compatibility")
            c.add_widget(make_label("Compare two birth dates using Pythagorean Life Path harmony.", 13, height=40))
            a = TextInput(
                hint_text="Person A Birth Date (YYYY-MM-DD)",
                multiline=False,
                size_hint_y=None,
                height=dp(46),
                padding=[dp(10), dp(11)],
                background_normal="",
                background_color=get_color_from_hex("#222038"),
                foreground_color=get_color_from_hex("#FFFFFF"),
                hint_text_color=get_color_from_hex("#86819E")
            )
            b = TextInput(
                hint_text="Person B Birth Date (YYYY-MM-DD)",
                multiline=False,
                size_hint_y=None,
                height=dp(46),
                padding=[dp(10), dp(11)],
                background_normal="",
                background_color=get_color_from_hex("#222038"),
                foreground_color=get_color_from_hex("#FFFFFF"),
                hint_text_color=get_color_from_hex("#86819E")
            )
            c.add_widget(a)
            c.add_widget(b)

            def compare(_):
                try:
                    na, nb = numerology_date(a.text), numerology_date(b.text)
                    distance = min((na - nb) % 9, (nb - na) % 9)
                    themes = [
                        "Natural resonance, shared rhythms, and mutual understanding.",
                        "Complementary strengths that thrive with open communication.",
                        "Distinct priorities that encourage patience and fresh perspectives.",
                        "Dynamic balance between independence and shared goals."
                    ]
                    msg = (
                        f"Person A Life Path: {na} — {NUMBER_MEANINGS.get(na)}\n\n"
                        f"Person B Life Path: {nb} — {NUMBER_MEANINGS.get(nb)}\n\n"
                        f"Relational Reflection: {themes[distance % len(themes)]}\n\n"
                        "Symbolic reflection only; not a relationship prediction."
                    )
                    self.show_text_popup("Compatibility Reflection", msg)
                except Exception as exc:
                    self.toast(f"Enter both birth dates as YYYY-MM-DD:\n{exc}")

            self.add_button(c, "COMPARE LIFE PATHS", compare)
            return box

        def reports_tab(self) -> BoxLayout:
            box, c = self.panel()
            self.add_heading(c, "Comparative Synthesis Reports")
            c.add_widget(make_label(
                "Combines Vedic & Western element balance, Numerology, and Palmistry into Strong Points, "
                "Growth Areas, Watch-Points, and Traditional Yantra & Mantra recommendations.",
                13, height=76
            ))
            self.add_button(c, "GENERATE VEDIC COMPARATIVE REPORT", lambda *_: self.report("Vedic"))
            self.add_button(c, "GENERATE WESTERN COMPARATIVE REPORT", lambda *_: self.report("Western"), "#3B4A75")
            self.add_button(c, "VIEW SAVED PROFILE JSON", lambda *_: self.show_text_popup("Saved Profile", json.dumps(self.profile, indent=2)), "#2C2947")
            return box

        def safety_tab(self) -> BoxLayout:
            box, c = self.panel()
            self.add_heading(c, "Privacy, Security & App Info")
            c.add_widget(make_label(
                "OFFLINE PRIVACY: Your birth profile stays strictly inside this app's private Android sandbox. "
                "No personal profile data is transmitted to external servers.",
                13, height=78
            ))
            c.add_widget(make_label(
                "ANDROID 12–17 COMPATIBILITY: Built with scoped storage, hardware-accelerated SDL2 graphics, "
                "and adaptive mobile layouts without requesting camera, contacts, SMS, or GPS permissions.",
                13, height=84
            ))
            c.add_widget(make_label(
                "SERVER ADMIN MODE: Developers running this file on a server with ASTROTRINITY_SERVER=1 "
                "enable the HMAC-SHA256 Email-OTP FastAPI Admin backend.",
                13, height=76
            ))
            self.add_button(c, "DELETE SAVED BIRTH PROFILE", self.confirm_delete_profile, "#943246")
            c.add_widget(make_label(f"{APP_NAME} • Release v{APP_VERSION} • Android 12–17 Compatible", 11, "#B5B0D4", 30))
            return box

        def confirm_delete_profile(self, _=None) -> None:
            body = BoxLayout(orientation="vertical", padding=dp(12), spacing=dp(10))
            body.add_widget(make_label("Permanently delete your saved birth profile from this device?", 14, height=64))
            actions = BoxLayout(size_hint_y=None, height=dp(46), spacing=dp(8))
            cancel = Button(text="CANCEL", background_normal="", background_color=get_color_from_hex("#3B3859"))
            delete = Button(text="DELETE", background_normal="", background_color=get_color_from_hex("#943246"), bold=True)
            actions.add_widget(cancel)
            actions.add_widget(delete)
            body.add_widget(actions)
            popup = Popup(title="Confirm Deletion", content=body, size_hint=(0.9, 0.40), auto_dismiss=False)
            cancel.bind(on_release=popup.dismiss)

            def do_delete(_):
                defaults = {"name": "", "date": "1990-01-01", "time": "12:00", "tz": "5.5", "lat": "22.5726", "lon": "88.3639"}
                self.profile = defaults
                try:
                    path = os.path.join(self.user_data_dir, DATA_FILE)
                    if os.path.exists(path):
                        os.remove(path)
                    tmp_path = path + ".tmp"
                    if os.path.exists(tmp_path):
                        os.remove(tmp_path)
                except OSError as exc:
                    popup.dismiss()
                    self.toast(f"Could not delete profile file: {exc}")
                    return
                for key, widget in getattr(self, "dashboard_fields", {}).items():
                    widget.text = defaults[key]
                popup.dismiss()
                self.toast("Saved birth profile deleted.")

            delete.bind(on_release=do_delete)
            popup.open()

        def on_pause(self) -> bool:
            return True

        def report(self, mode: str) -> None:
            try:
                p = self.read_dashboard_profile()
                self.profile = p
                chart = calculate_chart(p["date"], p["time"], float(p["tz"]), float(p["lat"]), float(p["lon"]))
                self.chart_result = chart
                findings = build_comparative_findings(chart, p, getattr(self, "palm_observations", {}))
                name = p.get("name") or "Birth Profile"
                report_parts = [
                    f"{APP_NAME} v{APP_VERSION} — COMPARATIVE REPORT",
                    f"Profile: {name}",
                    f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}",
                    "",
                    "1. STRONG POINTS",
                    *[f"• {item}" for item in findings["strong"]],
                    "",
                    "2. WEAK POINTS / AREAS FOR GROWTH",
                    *[f"• {item}" for item in findings["weak"]],
                    "",
                    "3. PROBLEMS / POTENTIAL WATCH-POINTS",
                    *[f"• {item}" for item in findings["problems"]],
                    "",
                    "4. COMPARATIVE BASIS",
                    f"Vedic Element Balance: {findings['vedic_counts']}",
                    f"Western Element Balance: {findings['western_counts']}",
                    f"Numerology Life Path: {findings['life_path']}",
                    "Palmistry Inputs: " + (
                        ", ".join(f"{k}={v}" for k, v in self.palm_observations.items())
                        if getattr(self, "palm_observations", {}) else "None entered"
                    ),
                    "",
                    "5. TRADITIONAL YANTRA & MANTRA SUGGESTIONS",
                    *[f"• {item}" for item in findings["remedies"]],
                    "",
                    "6. CHART DETAILS",
                    build_chart_text(chart, mode),
                    "",
                    "7. DISCLAIMER",
                    "Educational and traditional reflection only. Not scientifically validated. "
                    "Do not replace qualified medical, legal, financial, or mental-health care."
                ]
                self.show_text_popup(f"{mode} Comparative Report", "\n".join(report_parts))
            except Exception as exc:
                self.toast(f"Report error: {exc}")

    AstroTrinityUltraApp().run()


def run_host_app() -> None:
    run_android()


if __name__ == "__main__":
    if os.getenv("ASTROTRINITY_SERVER", "").strip().lower() in ("1", "true", "yes"):
        run_server()
    else:
        run_host_app()
