"""SQLite storage. Holds ONLY non-secret data: users (password hashes),
the encrypted vault blob, and an audit log. Shares/master key are never stored."""
import os
import sqlite3
from datetime import datetime, timezone

if os.environ.get("VERCEL"):
    DB_PATH = "/tmp/vault.db"
else:
    DB_PATH = os.environ.get(
        "VAULT_DB",
        os.path.join(os.path.dirname(__file__), "vault.db")
    )


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
            role TEXT NOT NULL, member_no INTEGER);
        CREATE TABLE IF NOT EXISTS vault(
            id INTEGER PRIMARY KEY CHECK (id = 1),
            nonce BLOB, ciphertext BLOB, tag BLOB, created_at TEXT,
            threshold INTEGER, total INTEGER);
        CREATE TABLE IF NOT EXISTS audit_log(
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, username TEXT,
            event TEXT, detail TEXT);
        """)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def log(username, event, detail=""):
    with get_conn() as c:
        c.execute("INSERT INTO audit_log(ts,username,event,detail) VALUES(?,?,?,?)",
                  (now(), username, event, detail))


def recent_logs(limit=50):
    with get_conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT ts,username,event,detail FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))]


def get_user(username):
    with get_conn() as c:
        r = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        return dict(r) if r else None


def add_user(username, password_hash, role, member_no=None):
    with get_conn() as c:
        c.execute("INSERT OR REPLACE INTO users VALUES(?,?,?,?)",
                  (username, password_hash, role, member_no))


def save_vault(nonce, ciphertext, tag, threshold, total):
    with get_conn() as c:
        c.execute("INSERT OR REPLACE INTO vault VALUES(1,?,?,?,?,?,?)",
                  (nonce, ciphertext, tag, now(), threshold, total))


def load_vault():
    with get_conn() as c:
        r = c.execute("SELECT * FROM vault WHERE id=1").fetchone()
        return dict(r) if r else None
