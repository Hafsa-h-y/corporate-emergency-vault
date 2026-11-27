"""Password hashing, seeding of demo accounts, login throttling and role checks."""
import os
import time
from functools import wraps
from flask import session, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
import database as db

MAX_FAILS, LOCK_SECONDS = 5, 300
_fails = {}   # username -> (count, first_fail_time)  (in memory; fine for a demo)


def seed_users():
    """Create 1 admin + 5 board members. Passwords come from env vars in
    production; the defaults below are for local classroom demo ONLY."""
    admin_pw = os.environ.get("ADMIN_PASSWORD", "Admin@Vault2026")
    db.add_user("admin", generate_password_hash(admin_pw), "admin")
    for n in range(1, 6):
        pw = os.environ.get(f"MEMBER{n}_PASSWORD", f"Member{n}@Vault2026")
        db.add_user(f"member{n}", generate_password_hash(pw), "member", n)


def locked(username):
    cnt, first = _fails.get(username, (0, 0))
    if cnt >= MAX_FAILS and time.time() - first < LOCK_SECONDS:
        return True
    if cnt >= MAX_FAILS:
        _fails.pop(username, None)
    return False


def authenticate(username, password):
    if locked(username):
        return None, "Account temporarily locked (too many failed attempts)"
    user = db.get_user(username)
    # always run a hash check to keep timing similar for unknown users
    dummy = generate_password_hash("dummy")
    ok = check_password_hash(user["password_hash"] if user else dummy, password or "")
    if user and ok:
        _fails.pop(username, None)
        return user, None
    cnt, first = _fails.get(username, (0, time.time()))
    _fails[username] = (cnt + 1, first)
    return None, "Invalid username or password"


def login_required(role=None):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if "user" not in session:
                return jsonify(error="Authentication required"), 401
            if role and session.get("role") != role:
                return jsonify(error="Forbidden"), 403
            return fn(*a, **kw)
        return wrapper
    return deco
