import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, request, jsonify
from functools import wraps
from config import Config
from server.crypto import (
    AESCipher, generate_token, verify_token, hash_hwid, generate_key
)
from server.database import Database

Config.validate()

app = Flask(__name__)
db = Database(os.environ.get("DB_PATH", "keys.db"))
cipher = AESCipher(Config.AES_KEY)


# ---- middleware ----

def rate_limited(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        ip = request.headers.get("X-Forwarded-For", request.remote_addr)
        if not db.check_rate_limit(ip, Config.RATE_LIMIT_WINDOW, Config.RATE_LIMIT_MAX_REQUESTS):
            db.log_event("rate_limit", "blocked", ip_addr=ip)
            return jsonify({"error": "Too many requests. Slow down."}), 429
        return f(*args, **kwargs)
    return wrapper


def require_auth_header(f):
    """
    Protects internal/admin endpoints. Expects a simple bearer token
    that matches the AES key hash -- good enough for server-to-server
    calls from the discord bot.
    """
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return jsonify({"error": "Unauthorized"}), 401
        token = auth[7:]
        expected = hash_hwid(Config.AES_KEY)  # reuse the hash func, its just sha256
        if token != expected:
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return wrapper


# ---- public endpoints ----

@app.route("/api/v1/redeem", methods=["POST"])
@rate_limited
def redeem():
    """
    Client sends their key + hwid. If the key exists and hasnt been
    claimed yet, bind it to this hwid and hand back a session token.
    """
    data = request.get_json(silent=True)
    if not data or "key" not in data or "hwid" not in data:
        return jsonify({"error": "Missing key or hwid"}), 400

    key = data["key"].strip().upper()
    hwid = data["hwid"].strip()
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    hwid_h = hash_hwid(hwid)

    record = db.get_key(key)
    if not record:
        db.log_event("redeem", "failed", key=key, hwid_hash=hwid_h, ip_addr=ip, detail="key not found")
        return jsonify({"error": "Invalid key"}), 403

    if record["redeemed"]:
        # already redeemed -- check if same hwid
        if record["hwid_hash"] == hwid_h:
            db.log_event("redeem", "duplicate", key=key, hwid_hash=hwid_h, ip_addr=ip)
            return jsonify({"error": "Key already redeemed on this device. Use /validate."}), 400
        db.log_event("redeem", "failed", key=key, hwid_hash=hwid_h, ip_addr=ip, detail="hwid mismatch")
        return jsonify({"error": "Key already bound to another device"}), 403

    success = db.redeem_key(key, hwid_h)
    if not success:
        db.log_event("redeem", "failed", key=key, hwid_hash=hwid_h, ip_addr=ip, detail="expired or race condition")
        return jsonify({"error": "Key expired or unavailable"}), 403

    ttl = Config.TOKEN_EXPIRY_HOURS * 3600
    token = generate_token(hwid_h, key, ttl)
    encrypted = cipher.encrypt(token).hex()

    db.log_event("redeem", "success", key=key, hwid_hash=hwid_h, ip_addr=ip)
    return jsonify({"token": encrypted, "expires_in": ttl}), 200


@app.route("/api/v1/validate", methods=["POST"])
@rate_limited
def validate():
    """
    Ongoing session validation. Client sends key + hwid, server checks
    the binding and returns a fresh token if everything lines up.
    """
    data = request.get_json(silent=True)
    if not data or "key" not in data or "hwid" not in data:
        return jsonify({"error": "Missing key or hwid"}), 400

    key = data["key"].strip().upper()
    hwid = data["hwid"].strip()
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    hwid_h = hash_hwid(hwid)

    record = db.validate_key(key, hwid_h)
    if not record:
        db.log_event("validate", "failed", key=key, hwid_hash=hwid_h, ip_addr=ip)
        return jsonify({"error": "Validation failed"}), 403

    ttl = Config.TOKEN_EXPIRY_HOURS * 3600
    token = generate_token(hwid_h, key, ttl)
    encrypted = cipher.encrypt(token).hex()

    db.log_event("validate", "success", key=key, hwid_hash=hwid_h, ip_addr=ip)
    return jsonify({"token": encrypted, "expires_in": ttl}), 200


@app.route("/api/v1/heartbeat", methods=["POST"])
@rate_limited
def heartbeat():
    """
    Lightweight check-in. Loader pings this periodically to confirm
    the session is still valid without doing a full revalidation.
    """
    data = request.get_json(silent=True)
    if not data or "token" not in data:
        return jsonify({"error": "Missing token"}), 400

    try:
        raw = cipher.decrypt(bytes.fromhex(data["token"]))
    except Exception:
        return jsonify({"error": "Invalid token"}), 403

    parsed = verify_token(raw)
    if not parsed:
        return jsonify({"error": "Token expired or tampered"}), 403

    return jsonify({"status": "alive", "expires": parsed["expiry"]}), 200


# ---- admin endpoints (called by the discord bot) ----

@app.route("/api/v1/admin/generate", methods=["POST"])
@require_auth_header
def admin_generate():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Missing body"}), 400

    duration = data.get("duration_hours", 720)  # default 30 days
    count = min(data.get("count", 1), 50)        # cap at 50 per call
    note = data.get("note", "")
    created_by = data.get("created_by", "bot")

    keys = []
    for _ in range(count):
        k = generate_key(Config.KEY_PREFIX, Config.KEY_LENGTH)
        result = db.create_key(k, duration, created_by=created_by, note=note)
        keys.append(result)

    db.log_event("generate", "success", detail=f"generated {count} keys")
    return jsonify({"keys": keys}), 201


@app.route("/api/v1/admin/revoke", methods=["POST"])
@require_auth_header
def admin_revoke():
    data = request.get_json(silent=True)
    if not data or "key" not in data:
        return jsonify({"error": "Missing key"}), 400

    success = db.revoke_key(data["key"])
    status = "success" if success else "not_found"
    db.log_event("revoke", status, key=data["key"])
    return jsonify({"revoked": success}), 200 if success else 404


@app.route("/api/v1/admin/keys", methods=["GET"])
@require_auth_header
def admin_list_keys():
    limit = min(int(request.args.get("limit", 50)), 200)
    offset = int(request.args.get("offset", 0))
    keys = db.list_keys(limit, offset)
    total_active = db.count_active_keys()
    return jsonify({"keys": keys, "active_count": total_active}), 200


@app.route("/api/v1/admin/logs", methods=["GET"])
@require_auth_header
def admin_logs():
    limit = min(int(request.args.get("limit", 100)), 500)
    logs = db.get_logs(limit)
    return jsonify({"logs": logs}), 200


@app.route("/api/v1/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200


if __name__ == "__main__":
    app.run(host=Config.HOST, port=Config.PORT, debug=Config.DEBUG)
