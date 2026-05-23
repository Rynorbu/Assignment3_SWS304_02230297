"""
Assignment 3 - Part B: Vulnerable Flask Application
Demonstrates: MD5 token reset (Part B-i), OTP brute-force endpoint (Part B-ii),
and Host Header Injection (Part B-iii).
"""

import hashlib
import time
import random
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

# ─── In-memory "database" ────────────────────────────────────────────────────
users = {
    "victim@example.com": {"id": 1, "password": "secret123"},
}

# Stores { user_id: {"token": ..., "expires": ...} }
reset_tokens = {}

# Stores { user_id: {"otp": ..., "expires": ...} }
otp_store = {}


# ─── Helpers ─────────────────────────────────────────────────────────────────
class FakeDB:
    def get_user(self, email):
        if email in users:
            return type("User", (), {"id": users[email]["id"], "email": email})()
        return None

    def save_token(self, user_id, token, expires=None):
        reset_tokens[user_id] = {"token": token, "expires": expires}

    def get_token(self, token):
        for uid, data in reset_tokens.items():
            if data["token"] == token:
                return uid
        return None

    def save_otp(self, user_id, otp):
        otp_store[user_id] = {"otp": otp, "expires": time.time() + 600}

    def get_otp(self, user_id):
        return otp_store.get(user_id)


db = FakeDB()
sent_emails = []  # Capture sent emails so we can display them in the UI


def send_email(to, body):
    """Fake mailer — just stores the email so we can display it."""
    sent_emails.append({"to": to, "body": body, "at": time.strftime("%H:%M:%S")})
    print(f"[MAIL] To: {to}\n       {body}")


# ─── HTML templates ───────────────────────────────────────────────────────────
INDEX_HTML = """
<!DOCTYPE html>
<html>
<head>
  <title>Vulnerable Password Reset Demo</title>
  <style>
    body { font-family: Arial, sans-serif; max-width: 700px; margin: 40px auto; padding: 0 20px; background:#f5f5f5; }
    h1 { color: #c0392b; } h2 { color: #2c3e50; }
    form { background:#fff; padding:20px; border-radius:6px; margin-bottom:20px; box-shadow:0 2px 4px rgba(0,0,0,.1); }
    input[type=text],input[type=email],input[type=password] { width:100%; padding:8px; margin:6px 0 14px; box-sizing:border-box; }
    button { background:#c0392b; color:#fff; padding:10px 20px; border:none; border-radius:4px; cursor:pointer; }
    button:hover { background:#a93226; }
    .box { background:#fff; padding:16px; border-radius:6px; margin-bottom:16px; box-shadow:0 2px 4px rgba(0,0,0,.1); }
    .warn { color:#e67e22; font-weight:bold; }
    code { background:#eee; padding:2px 6px; border-radius:3px; font-size:.9em; }
    a { color:#2980b9; }
  </style>
</head>
<body>
  <h1>Vulnerable Password Reset - Lab</h1>
  <p class="warn">This app is intentionally insecure. For educational use only.</p>

  <h2>Part B(i) - Forgot Password (MD5 Token)</h2>
  <form action="/forgot" method="POST">
    <label>Email: <input type="email" name="email" value="victim@example.com"></label>
    <button type="submit">Send Reset Link</button>
  </form>

  <h2>Part B(ii) - Forgot Password (OTP)</h2>
  <form action="/forgot-otp" method="POST">
    <label>Email: <input type="email" name="email" value="victim@example.com"></label>
    <button type="submit">Send OTP</button>
  </form>

  <form action="/verify-otp" method="POST">
    <label>Email: <input type="email" name="email" value="victim@example.com"></label>
    <label>OTP (6 digits): <input type="text" name="otp" placeholder="000000"></label>
    <button type="submit">Verify OTP</button>
  </form>

  <h2>Sent Emails (server-side log)</h2>
  <div class="box">
    {% if emails %}
      {% for m in emails|reverse %}
        <p><strong>To:</strong> {{ m.to }} &nbsp; <strong>At:</strong> {{ m.at }}<br>{{ m.body }}</p><hr>
      {% endfor %}
    {% else %}
      <em>No emails sent yet.</em>
    {% endif %}
  </div>

  <h2>Quick links</h2>
  <ul>
    <li><a href="/reset-store">/reset-store</a> - view stored tokens (debug)</li>
    <li><a href="/otp-store">/otp-store</a> - view stored OTPs (debug)</li>
  </ul>
</body>
</html>
"""


# ─── Part B(i): Vulnerable MD5 token endpoint ────────────────────────────────
@app.route("/", methods=["GET"])
def index():
    return render_template_string(INDEX_HTML, emails=sent_emails)


@app.route("/forgot", methods=["POST"])
def forgot():
    """
    VULNERABLE endpoint (Part A-ii / Part B-i).
    Vulnerabilities:
      1. MD5 — not cryptographically random
      2. No expiry (expires=None)
      3. Host header used for link construction → poisoning
      4. 404 leaks whether email exists (enumeration)
    """
    email = request.form["email"]
    user = db.get_user(email)
    if not user:
        return "No such user", 404                          # ← enumeration

    token = hashlib.md5(
        (email + str(int(time.time()))).encode()
    ).hexdigest()                                           # ← MD5, predictable

    db.save_token(user.id, token, expires=None)             # ← no expiry

    link = f"http://{request.host}/reset?token={token}"    # ← Host injection
    send_email(email, f"Reset your password: {link}")
    return f"Reset link sent! &nbsp;<a href='/'>Back</a><br><br>Token: <code>{token}</code>"


@app.route("/reset", methods=["GET"])
def reset():
    token = request.args.get("token", "")
    uid = db.get_token(token)
    if uid is None:
        return "Invalid or expired token", 400
    return f"<h2>Token valid!</h2><p>User ID {uid} may now reset their password.</p><a href='/'>Back</a>"


# ─── Part B(ii): OTP endpoint (NO rate limiting) ─────────────────────────────
@app.route("/forgot-otp", methods=["POST"])
def forgot_otp():
    """Issues a 6-digit numeric OTP with NO rate limiting — intentionally vulnerable."""
    email = request.form["email"]
    user = db.get_user(email)
    if not user:
        return "No such user", 404

    otp = str(random.randint(0, 999999)).zfill(6)   # 6-digit OTP, NOT secrets.randbelow
    db.save_otp(user.id, otp)
    send_email(email, f"Your OTP is: {otp}")
    return f"OTP sent! &nbsp;<a href='/'>Back</a>"


@app.route("/verify-otp", methods=["POST"])
def verify_otp():
    """
    Verifies OTP — NO rate limiting, NO lockout.
    Returns 200 on success so the brute-force script can detect it.
    """
    email = request.form.get("email", "")
    candidate = request.form.get("otp", "")

    user = db.get_user(email)
    if not user:
        return jsonify({"status": "fail", "reason": "no user"}), 404

    record = db.get_otp(user.id)
    if not record:
        return jsonify({"status": "fail", "reason": "no otp issued"}), 400

    if time.time() > record["expires"]:
        return jsonify({"status": "fail", "reason": "expired"}), 400

    if candidate == record["otp"]:
        # Single-use semantics intentionally MISSING — another vulnerability
        return jsonify({"status": "success", "message": "Password reset allowed", "otp": candidate}), 200

    return jsonify({"status": "fail", "reason": "wrong otp"}), 401


# ─── Debug endpoints ──────────────────────────────────────────────────────────
@app.route("/reset-store")
def show_reset_store():
    return jsonify(reset_tokens)


@app.route("/otp-store")
def show_otp_store():
    return jsonify(otp_store)


if __name__ == "__main__":
    print("=" * 60)
    print("  Vulnerable Password Reset Lab - Assignment 3 Part B")
    print("  Running at: http://127.0.0.1:5000")
    print("=" * 60)
    app.run(debug=True, port=5000)
