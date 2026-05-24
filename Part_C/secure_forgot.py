"""
Part C(i) — Hardened Password Reset Endpoint
CSF Security Assignment | Kinley Tenzin Yonten

Fixes all five vulnerabilities from Part A(ii):
  1. Cryptographically random token  (secrets.token_hex)
  2. Hashed storage                  (SHA-256, raw token never persisted)
  3. Explicit expiry                 (30-minute UTC-aware timestamp)
  4. Single-use semantics            ("used" flag, record deleted after redemption)
  5. Fixed base URL                  (BASE_URL constant, Host header never read)
"""

import hashlib                                       # SHA-256 hashing for stored token
import secrets                                       # OS CSPRNG — replaces hashlib.md5
from datetime import datetime, timedelta, timezone   # explicit expiry timestamps
from flask import Flask, request

app = Flask(__name__)

# ── CHANGE 1: Fixed base URL constant ────────────────────────────────────────
# Was:  f"http://{request.host}/reset?token={token}"
# Why:  request.host is attacker-controlled via the Host header (Host Header
#       Injection). A hard-coded constant is immune to that attack.
BASE_URL = "https://myapp.example.com"

# In-memory token store — replace with a real database in production.
# Schema: { user_id: {"hash": str, "expires": datetime, "used": bool} }
TOKEN_STORE = {}


# ── Mock helpers (replace with real DB + mailer in production) ────────────────
def db_get_user(email):
    users = {"victim@example.com": {"id": 1, "email": email}}
    return users.get(email)

def send_email(to_address, reset_link):
    print(f"[EMAIL] To: {to_address}\nReset link: {reset_link}")


# ── Secure forgot-password endpoint ──────────────────────────────────────────
@app.route("/forgot", methods=["POST"])
def forgot():
    email = request.form["email"]
    user  = db_get_user(email)

    # CHANGE 2: Uniform response whether the email exists or not.
    # Was:  return "No such user", 404
    # Why:  A 404 leaks whether an address is registered (email enumeration).
    #       Returning 200 with an identical body in both cases closes that
    #       information side-channel.
    if not user:
        return "If that address is registered you will receive a reset email.", 200

    # CHANGE 3: secrets.token_hex(32) replaces hashlib.md5(email + timestamp).
    # Was:  token = hashlib.md5((email + str(int(time.time()))).encode()).hexdigest()
    # Why:  MD5 of predictable inputs is trivially precomputed or brute-forced.
    #       secrets.token_hex(32) draws 256 bits from the OS CSPRNG — unpredictable
    #       even to an attacker who knows the email address and the current time.
    raw_token = secrets.token_hex(32)

    # CHANGE 4: Store the SHA-256 hash of the token, not the raw token.
    # Was:  db.save_token(user.id, token, expires=None)
    # Why:  If the token table is dumped (SQL injection, backup leak) the attacker
    #       obtains only hashes. SHA-256 of a 256-bit random token is not invertible.
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()

    # CHANGE 5: Explicit 30-minute expiry replaces expires=None.
    # Was:  db.save_token(user.id, token, expires=None)
    # Why:  Without an expiry a token is valid forever. A 30-minute window limits
    #       the damage window if a token is stolen from an email archive or logs.
    expiry = datetime.now(timezone.utc) + timedelta(minutes=30)

    # CHANGE 6: "used" flag enforces single-use semantics.
    # Was:  (no such flag — token could be replayed indefinitely)
    # Why:  After a successful reset the token is marked used and deleted, so
    #       replaying the same link (e.g., from email history) has no effect.
    TOKEN_STORE[user["id"]] = {
        "hash":    token_hash,
        "expires": expiry,
        "used":    False,
    }

    # CHANGE 7: BASE_URL constant replaces f"http://{request.host}/reset".
    # Was:  link = f"http://{request.host}/reset?token={token}"
    # Why:  Eliminates Host Header Injection — the link always points to the
    #       legitimate domain regardless of what Host value the caller sent.
    link = f"{BASE_URL}/reset?token={raw_token}"

    send_email(email, link)

    # Uniform response (same as the "no user" branch above).
    return "If that address is registered you will receive a reset email.", 200


# ── Secure reset endpoint (validates and redeems the token) ──────────────────
@app.route("/reset", methods=["POST"])
def reset_password():
    raw_token    = request.form.get("token", "")
    new_password = request.form.get("password", "")

    # Hash the submitted token so we can compare against the stored hash.
    submitted_hash = hashlib.sha256(raw_token.encode()).hexdigest()

    for uid, record in list(TOKEN_STORE.items()):

        if record["hash"] != submitted_hash:
            continue

        # Expiry check — reject tokens older than 30 minutes.
        if datetime.now(timezone.utc) > record["expires"]:
            TOKEN_STORE.pop(uid, None)
            return "Reset link has expired. Please request a new one.", 400

        # Single-use check — reject if already consumed.
        if record["used"]:
            return "Reset link has already been used.", 400

        # Mark as used immediately (before any further work) to prevent
        # a race condition where two simultaneous requests both pass this check.
        record["used"] = True

        # TODO: hash new_password with bcrypt/argon2 before persisting.
        print(f"[DB] Password updated for user {uid}")

        # Delete the record entirely — token is now fully spent.
        TOKEN_STORE.pop(uid, None)
        return "Password reset successfully.", 200

    return "Invalid or expired reset link.", 400


if __name__ == "__main__":
    print("Secure reset app running at http://127.0.0.1:5000")
    app.run(debug=False, port=5000)
