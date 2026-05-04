import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

from flask import Flask, jsonify, request, session, send_from_directory
from flask_cors import CORS
from werkzeug.security import check_password_hash, generate_password_hash


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "app.db")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def db_connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    with db_connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS admins (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              full_name TEXT NOT NULL,
              email TEXT NOT NULL UNIQUE,
              password_hash TEXT NOT NULL,
              created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS password_resets (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              admin_id INTEGER NOT NULL,
              token TEXT NOT NULL UNIQUE,
              expires_at TEXT NOT NULL,
              used_at TEXT,
              created_at TEXT NOT NULL,
              FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS opportunities (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              admin_id INTEGER NOT NULL,
              name TEXT NOT NULL,
              duration TEXT NOT NULL,
              start_date TEXT NOT NULL,
              description TEXT NOT NULL,
              skills TEXT NOT NULL,
              category TEXT NOT NULL,
              future_opportunities TEXT NOT NULL,
              max_applicants INTEGER,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
            );
            """
        )


app = Flask(__name__, static_folder=None)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["JSON_SORT_KEYS"] = False

# The UI is loaded as a local HTML page in this repo.
# Enable cookie-based session access from that page.
CORS(app, supports_credentials=True)


@app.get("/")
def index():
    return send_from_directory(os.path.join(BASE_DIR, "sky"), "admin.html")


@app.get("/<path:path>")
def static_files(path: str):
    sky_dir = os.path.join(BASE_DIR, "sky")
    return send_from_directory(sky_dir, path)


def require_auth() -> int:
    admin_id = session.get("admin_id")
    if not admin_id:
        raise PermissionError("Not authenticated")
    return int(admin_id)


def json_error(message: str, status: int):
    return jsonify({"ok": False, "error": message}), status


@app.errorhandler(PermissionError)
def handle_perm_error(_err):
    return json_error("Unauthorized", 401)


# ---------------------------
# Auth
# ---------------------------

@app.post("/api/auth/signup")
def signup():
    data = request.get_json(silent=True) or {}
    full_name = (data.get("full_name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    confirm_password = data.get("confirm_password") or ""

    if not full_name or not email or not password or not confirm_password:
        return json_error("All fields are required.", 400)
    if "@" not in email or "." not in email:
        return json_error("Please enter a valid email address.", 400)
    if len(password) < 8:
        return json_error("Password must be at least 8 characters.", 400)
    if password != confirm_password:
        return json_error("Passwords do not match.", 400)

    with db_connect() as conn:
        existing = conn.execute("SELECT id FROM admins WHERE email = ?", (email,)).fetchone()
        if existing:
            return json_error("An account with this email already exists.", 409)
        conn.execute(
            "INSERT INTO admins(full_name, email, password_hash, created_at) VALUES (?,?,?,?)",
            (full_name, email, generate_password_hash(password), utcnow().isoformat()),
        )

    return jsonify({"ok": True})


@app.post("/api/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    remember_me = bool(data.get("remember_me"))

    if not email or not password:
        return json_error("Invalid email or password", 401)

    with db_connect() as conn:
        admin = conn.execute(
            "SELECT id, full_name, email, password_hash FROM admins WHERE email = ?",
            (email,),
        ).fetchone()

    if not admin or not check_password_hash(admin["password_hash"], password):
        return json_error("Invalid email or password", 401)

    session.clear()
    session["admin_id"] = int(admin["id"])
    session["email"] = admin["email"]
    session["full_name"] = admin["full_name"]

    # Remember Me: long-lived cookie; otherwise cookie expires on browser close.
    session.permanent = remember_me
    if remember_me:
        app.permanent_session_lifetime = timedelta(days=30)

    return jsonify(
        {
            "ok": True,
            "admin": {"email": admin["email"], "full_name": admin["full_name"]},
        }
    )


@app.post("/api/auth/logout")
def logout():
    session.clear()
    return jsonify({"ok": True})


@app.get("/api/auth/me")
def me():
    if not session.get("admin_id"):
        return jsonify({"ok": True, "admin": None})
    return jsonify(
        {
            "ok": True,
            "admin": {
                "email": session.get("email"),
                "full_name": session.get("full_name"),
            },
        }
    )


@app.post("/api/auth/forgot-password")
def forgot_password():
    """
    Always return a success response, regardless of whether the email exists.
    If it exists, generate a token that expires in 1 hour and log the link.
    """
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()

    if not email:
        # Still return success to avoid leaking anything.
        return jsonify({"ok": True})

    with db_connect() as conn:
        admin = conn.execute("SELECT id FROM admins WHERE email = ?", (email,)).fetchone()
        if not admin:
            return jsonify({"ok": True})

        token = secrets.token_urlsafe(32)
        expires_at = (utcnow() + timedelta(hours=1)).isoformat()
        conn.execute(
            "INSERT INTO password_resets(admin_id, token, expires_at, created_at) VALUES (?,?,?,?)",
            (int(admin["id"]), token, expires_at, utcnow().isoformat()),
        )

    reset_link = f"{request.host_url.rstrip('/')}/api/auth/reset-password?token={token}"
    print(f"[password-reset-link] {email}: {reset_link} (expires in 1 hour)")

    return jsonify({"ok": True})


@app.post("/api/auth/reset-password")
def reset_password():
    """
    Minimal backend support for completing a password reset.
    The current UI does not implement a reset screen, but this endpoint allows
    the flow to be tested if needed.
    """
    data = request.get_json(silent=True) or {}
    token = (data.get("token") or "").strip()
    new_password = data.get("new_password") or ""
    confirm_password = data.get("confirm_password") or ""

    if not token:
        return json_error("Invalid reset link.", 400)
    if not new_password or len(new_password) < 8:
        return json_error("Password must be at least 8 characters.", 400)
    if new_password != confirm_password:
        return json_error("Passwords do not match.", 400)

    with db_connect() as conn:
        row = conn.execute(
            """
            SELECT pr.id, pr.admin_id, pr.expires_at, pr.used_at
            FROM password_resets pr
            WHERE pr.token = ?
            """,
            (token,),
        ).fetchone()

        if not row:
            return json_error("Invalid reset link.", 400)

        if row["used_at"] is not None:
            return json_error("This reset link has already been used.", 400)

        expires_at = datetime.fromisoformat(row["expires_at"])
        if expires_at < utcnow():
            return json_error("This reset link has expired. Please request a new one.", 400)

        conn.execute(
            "UPDATE admins SET password_hash = ? WHERE id = ?",
            (generate_password_hash(new_password), int(row["admin_id"])),
        )
        conn.execute(
            "UPDATE password_resets SET used_at = ? WHERE id = ?",
            (utcnow().isoformat(), int(row["id"])),
        )

    return jsonify({"ok": True})


# ---------------------------
# Opportunities
# ---------------------------

VALID_CATEGORIES = {"technology", "business", "design", "marketing", "data", "other"}


def serialize_opportunity(row: sqlite3.Row) -> dict:
    return {
        "id": int(row["id"]),
        "name": row["name"],
        "duration": row["duration"],
        "start_date": row["start_date"],
        "description": row["description"],
        "skills": [s.strip() for s in (row["skills"] or "").split(",") if s.strip()],
        "category": row["category"],
        "future_opportunities": row["future_opportunities"],
        "max_applicants": row["max_applicants"],
    }


@app.get("/api/opportunities")
def list_opportunities():
    admin_id = require_auth()
    with db_connect() as conn:
        rows = conn.execute(
            """
            SELECT *
            FROM opportunities
            WHERE admin_id = ?
            ORDER BY datetime(created_at) DESC
            """,
            (admin_id,),
        ).fetchall()
    return jsonify({"ok": True, "opportunities": [serialize_opportunity(r) for r in rows]})


@app.post("/api/opportunities")
def create_opportunity():
    admin_id = require_auth()
    data = request.get_json(silent=True) or {}

    name = (data.get("name") or "").strip()
    duration = (data.get("duration") or "").strip()
    start_date = (data.get("start_date") or "").strip()
    description = (data.get("description") or "").strip()
    skills = data.get("skills") or []
    category = (data.get("category") or "").strip()
    future_opportunities = (data.get("future_opportunities") or "").strip()
    max_applicants = data.get("max_applicants")

    if not all([name, duration, start_date, description, future_opportunities, category]) or not skills:
        return json_error("Please fill all required fields", 400)
    if category not in VALID_CATEGORIES:
        return json_error("Invalid category", 400)

    skills_str = ",".join([str(s).strip() for s in skills if str(s).strip()])
    if not skills_str:
        return json_error("Please fill all required fields", 400)

    max_applicants_int = None
    if max_applicants not in (None, ""):
        try:
            max_applicants_int = int(max_applicants)
        except ValueError:
            return json_error("Maximum Applicants must be a number", 400)

    now = utcnow().isoformat()
    with db_connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO opportunities(
              admin_id, name, duration, start_date, description, skills, category,
              future_opportunities, max_applicants, created_at, updated_at
            )
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                admin_id,
                name,
                duration,
                start_date,
                description,
                skills_str,
                category,
                future_opportunities,
                max_applicants_int,
                now,
                now,
            ),
        )
        opp_id = int(cur.lastrowid)
        row = conn.execute("SELECT * FROM opportunities WHERE id = ?", (opp_id,)).fetchone()

    return jsonify({"ok": True, "opportunity": serialize_opportunity(row)})


def load_owned_opportunity(conn: sqlite3.Connection, admin_id: int, opp_id: int) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM opportunities WHERE id = ? AND admin_id = ?",
        (opp_id, admin_id),
    ).fetchone()


@app.put("/api/opportunities/<int:opp_id>")
def update_opportunity(opp_id: int):
    admin_id = require_auth()
    data = request.get_json(silent=True) or {}

    name = (data.get("name") or "").strip()
    duration = (data.get("duration") or "").strip()
    start_date = (data.get("start_date") or "").strip()
    description = (data.get("description") or "").strip()
    skills = data.get("skills") or []
    category = (data.get("category") or "").strip()
    future_opportunities = (data.get("future_opportunities") or "").strip()
    max_applicants = data.get("max_applicants")

    if not all([name, duration, start_date, description, future_opportunities, category]) or not skills:
        return json_error("Please fill all required fields", 400)
    if category not in VALID_CATEGORIES:
        return json_error("Invalid category", 400)

    skills_str = ",".join([str(s).strip() for s in skills if str(s).strip()])
    if not skills_str:
        return json_error("Please fill all required fields", 400)

    max_applicants_int = None
    if max_applicants not in (None, ""):
        try:
            max_applicants_int = int(max_applicants)
        except ValueError:
            return json_error("Maximum Applicants must be a number", 400)

    with db_connect() as conn:
        row = load_owned_opportunity(conn, admin_id, opp_id)
        if not row:
            return json_error("Not found", 404)

        conn.execute(
            """
            UPDATE opportunities
            SET name = ?, duration = ?, start_date = ?, description = ?, skills = ?,
                category = ?, future_opportunities = ?, max_applicants = ?, updated_at = ?
            WHERE id = ? AND admin_id = ?
            """,
            (
                name,
                duration,
                start_date,
                description,
                skills_str,
                category,
                future_opportunities,
                max_applicants_int,
                utcnow().isoformat(),
                opp_id,
                admin_id,
            ),
        )
        updated = load_owned_opportunity(conn, admin_id, opp_id)

    return jsonify({"ok": True, "opportunity": serialize_opportunity(updated)})


@app.delete("/api/opportunities/<int:opp_id>")
def delete_opportunity(opp_id: int):
    admin_id = require_auth()
    with db_connect() as conn:
        row = load_owned_opportunity(conn, admin_id, opp_id)
        if not row:
            return json_error("Not found", 404)
        conn.execute("DELETE FROM opportunities WHERE id = ? AND admin_id = ?", (opp_id, admin_id))
    return jsonify({"ok": True})


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)

