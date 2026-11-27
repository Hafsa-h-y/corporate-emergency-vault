"""Corporate Emergency Vault - 3-of-5 threshold security system (Flask REST API)."""
import os
import secrets
import time
from flask import Flask, jsonify, request, session, send_from_directory

import authentication as auth
import database as db
import encryption as enc
import shamir
import security_tests

THRESHOLD, TOTAL = 3, 5
REQUEST_TTL = 600  # seconds a pending emergency-access request stays open

BASE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__, static_folder=os.path.join(BASE, "..", "frontend"), static_url_path="")
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=os.environ.get("PRODUCTION") == "1",
    PERMANENT_SESSION_LIFETIME=1800,
)

# Pending emergency-access request. Lives only in RAM; shares are never written to disk.
pending = {"started": 0, "shares": {}}   # shares: {member_no: share string}


def reset_pending():
    pending["started"] = 0
    pending["shares"] = {}


def init():
    db.init_db()
    auth.seed_users()


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'")
    return resp


@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


# ------------------------------ authentication ------------------------------
@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    user, err = auth.authenticate(str(data.get("username", "")), str(data.get("password", "")))
    if not user:
        db.log(str(data.get("username", ""))[:40], "LOGIN_FAILED", err)
        return jsonify(error=err), 401
    session.clear()
    session.permanent = True
    session.update(user=user["username"], role=user["role"], member_no=user["member_no"])
    db.log(user["username"], "LOGIN_OK")
    return jsonify(username=user["username"], role=user["role"], member_no=user["member_no"])


@app.post("/api/logout")
def logout():
    db.log(session.get("user", "-"), "LOGOUT")
    session.clear()
    return jsonify(ok=True)


@app.get("/api/me")
@auth.login_required()
def me():
    return jsonify(username=session["user"], role=session["role"], member_no=session.get("member_no"))


# --------------------------------- admin side --------------------------------
@app.post("/api/admin/initialize")
@auth.login_required("admin")
def initialize_vault():
    """Generate master key, encrypt sample vault, split key into 5 shares.
    Shares are returned ONCE and are not stored. The key is discarded."""
    key = enc.generate_master_key()
    document = (request.get_json(silent=True) or {}).get("document") or security_tests.SAMPLE.decode()
    nonce, ct, tag = enc.encrypt_vault(key, document[:5000].encode())
    shares = shamir.split_to_strings(key, THRESHOLD, TOTAL)
    db.save_vault(nonce, ct, tag, THRESHOLD, TOTAL)
    del key
    reset_pending()
    db.log(session["user"], "VAULT_INITIALIZED", f"{THRESHOLD}-of-{TOTAL}")
    return jsonify(threshold=THRESHOLD, total=TOTAL,
                   shares=[{"member": i + 1, "share": s} for i, s in enumerate(shares)])


@app.get("/api/admin/logs")
@auth.login_required("admin")
def logs():
    return jsonify(logs=db.recent_logs())


@app.post("/api/admin/security-tests")
@auth.login_required("admin")
def run_tests():
    results = security_tests.run_crypto_scenarios()
    # authentication experiment: call a protected endpoint with no session
    with app.test_client() as anon:
        code = anon.get("/api/vault/info").status_code
    results.append({"name": "Access vault API without authentication", "expected": "Access denied",
                    "actual": "Access denied" if code == 401 else "Access granted",
                    "detail": f"HTTP {code}", "passed": code == 401})
    with app.test_client() as anon:
        code = anon.post("/api/admin/initialize").status_code
    results.append({"name": "Admin endpoint without authentication", "expected": "Access denied",
                    "actual": "Access denied" if code == 401 else "Access granted",
                    "detail": f"HTTP {code}", "passed": code == 401})
    db.log(session["user"], "SECURITY_TESTS_RUN", f"{sum(r['passed'] for r in results)}/{len(results)} passed")
    return jsonify(results=results)


# ------------------------------- board-member side ---------------------------
@app.get("/api/vault/info")
@auth.login_required()
def vault_info():
    v = db.load_vault()
    if not v:
        return jsonify(initialized=False)
    return jsonify(initialized=True, created_at=v["created_at"],
                   threshold=v["threshold"], total=v["total"])


def _status():
    if pending["started"] and time.time() - pending["started"] > REQUEST_TTL:
        reset_pending()
    return {"received": len(pending["shares"]), "needed": THRESHOLD,
            "members": sorted(pending["shares"].keys())}


@app.get("/api/access/status")
@auth.login_required()
def access_status():
    return jsonify(_status())


@app.post("/api/access/reset")
@auth.login_required()
def access_reset():
    reset_pending()
    db.log(session["user"], "ACCESS_REQUEST_RESET")
    return jsonify(_status())


@app.post("/api/access/submit")
@auth.login_required("member")
def access_submit():
    """A logged-in board member submits THEIR OWN share. At 3 distinct valid
    shares the key is rebuilt in memory, used once to decrypt, then discarded."""
    user, member_no = session["user"], session["member_no"]
    vault = db.load_vault()
    if not vault:
        return jsonify(error="Vault has not been initialized by the administrator"), 409
    _status()  # expire old requests
    text = str((request.get_json(silent=True) or {}).get("share", "")).strip()
    try:
        idx, _ = shamir.decode_share(text)
    except shamir.ShamirError as e:
        db.log(user, "SHARE_REJECTED", str(e))
        return jsonify(error=f"Invalid share: {e}", **_status()), 400
    if idx != member_no:
        db.log(user, "SHARE_REJECTED", "share belongs to another member")
        return jsonify(error="This share does not belong to you. Each member may only submit their own share.",
                       **_status()), 403
    if member_no in pending["shares"]:
        db.log(user, "SHARE_REJECTED", "duplicate submission")
        return jsonify(error="You already submitted your share for this request.", **_status()), 409

    if not pending["started"]:
        pending["started"] = time.time()
    pending["shares"][member_no] = text
    db.log(user, "SHARE_ACCEPTED", f"{len(pending['shares'])}/{THRESHOLD}")

    if len(pending["shares"]) < THRESHOLD:
        return jsonify(unlocked=False, message="Share accepted. Waiting for more board members.", **_status())

    # threshold reached -> reconstruct in memory
    try:
        key = shamir.recover_from_strings(list(pending["shares"].values()), THRESHOLD)
        plaintext = enc.decrypt_vault(key, vault["nonce"], vault["ciphertext"], vault["tag"])
    except (shamir.ShamirError, enc.DecryptionError) as e:
        reset_pending()
        db.log(user, "UNLOCK_FAILED", str(e))
        return jsonify(unlocked=False, error=f"Vault could not be unlocked: {e}. Request cleared.",
                       **_status()), 400
    finally:
        key = None
    members = sorted(pending["shares"].keys())
    reset_pending()  # wipe shares from memory immediately
    db.log(user, "VAULT_UNLOCKED", f"members {members}")
    return jsonify(unlocked=True, members=members, document=plaintext.decode(errors="replace"),
                   received=THRESHOLD, needed=THRESHOLD)


init()

if __name__ == "__main__":
    app.run(debug=False, port=int(os.environ.get("PORT", 5000)))
