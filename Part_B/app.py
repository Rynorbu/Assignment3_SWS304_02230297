"""
Part B Lab Application — Vulnerable Password Reset Endpoints
Covers: B(i) original MD5 endpoint, B(ii) OTP endpoint, B(iii) Host-header injection
"""

import hashlib
import time
import random
import threading
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

# ── In-memory "database" ────────────────────────────────────────────────────
USERS = {
    "victim@example.com": {"id": 1, "password": "hunter2"},
}

# Stores active tokens/OTPs:  { user_id: {"value": ..., "expires": ...} }
TOKEN_STORE = {}
OTP_STORE   = {}

# ── Simple home page ────────────────────────────────────────────────────────
HOME_HTML = """
<!DOCTYPE html>
<html>
<head>
  <title>Vulnerable Reset Lab</title>
  <style>
    body { font-family: monospace; background:#1a1a2e; color:#eee; padding:40px; }
    h1   { color:#e94560; }
    h2   { color:#0f3460; background:#e94560; padding:6px 12px; border-radius:4px; }
    form { background:#16213e; padding:20px; border-radius:8px; margin:16px 0; width:360px; }
    input[type=text],input[type=email],input[type=password] {
      width:100%; padding:8px; margin:6px 0 14px 0; background:#0f3460;
      border:1px solid #e94560; color:#eee; border-radius:4px; box-sizing:border-box;
    }
    button { background:#e94560; color:#fff; border:none; padding:10px 24px;
             border-radius:4px; cursor:pointer; font-size:1em; }
    .badge { background:#e94560; border-radius:4px; padding:2px 8px; font-size:.8em; }
    .url   { color:#aef; font-size:.85em; margin-top:4px; }
    pre    { background:#0f3460; padding:12px; border-radius:4px; font-size:.85em; overflow:auto; }
  </style>
</head>
<body>
  <h1>CSF Assignment — Vulnerable Password Reset Lab</h1>
  <p>Running at <strong>http://127.0.0.1:5000</strong></p>

  <!-- B(i): Original MD5 / Host-header-injectable endpoint -->
  <h2>B(i) &amp; B(iii) — Forgot Password (MD5 token, Host-injectable)</h2>
  <form action="/forgot" method="POST">
    <label>Email</label>
    <input type="email" name="email" value="victim@example.com">
    <button type="submit">Send Reset Link</button>
  </form>
  <p class="url">POST /forgot</p>

  <!-- B(ii): OTP endpoint -->
  <h2>B(ii) — Request OTP (6-digit, no rate-limit)</h2>
  <form action="/forgot-otp" method="POST">
    <label>Email</label>
    <input type="email" name="email" value="victim@example.com">
    <button type="submit">Send OTP</button>
  </form>
  <p class="url">POST /forgot-otp &nbsp;|&nbsp; POST /verify-otp</p>

  <!-- Manual OTP verifier for demo -->
  <h2>Manual OTP Verify (for demo)</h2>
  <form action="/verify-otp" method="POST">
    <label>Email</label>
    <input type="email" name="email" value="victim@example.com">
    <label>OTP</label>
    <input type="text" name="otp" placeholder="000000">
    <button type="submit">Verify</button>
  </form>

  <h2>Active OTP (lab helper — would not exist in real app)</h2>
  <pre id="otp">GET /debug/otp to see current OTP</pre>
</body>
</html>
"""


@app.route("/")
def index():
    return render_template_string(HOME_HTML)


# ── B(i) + B(iii): Original vulnerable endpoint ─────────────────────────────
@app.route("/forgot", methods=["POST"])
def forgot():
    email = request.form["email"]
    user  = USERS.get(email)
    if not user:
        return "No such user", 404

    # VULN 1: Weak token — MD5 of predictable inputs
    token = hashlib.md5(
        (email + str(int(time.time()))).encode()
    ).hexdigest()

    # VULN 2: No expiry stored
    TOKEN_STORE[user["id"]] = {"value": token, "expires": None}

    # VULN 3: Host header used to build link — injectable via Burp Suite
    link = f"http://{request.host}/reset?token={token}"

    # VULN 4: Simulated email send (prints to console for lab)
    print(f"\n[EMAIL SENT TO {email}]\nReset link: {link}\n")

    # Return the link in the response body for easy lab observation
    return (
        f"Reset link sent.<br><br>"
        f"<b>Simulated email body:</b><br>"
        f'<a href="{link}">{link}</a>'
    ), 200


@app.route("/reset", methods=["GET"])
def reset_page():
    token = request.args.get("token", "")
    # Find user with this token
    for uid, data in TOKEN_STORE.items():
        if data["value"] == token:
            return f"Token valid for user {uid}. You may now set a new password."
    return "Invalid or expired token", 400


# ── B(ii): OTP endpoint — 6-digit, no rate-limit ────────────────────────────
@app.route("/forgot-otp", methods=["POST"])
def forgot_otp():
    email = request.form["email"]
    user  = USERS.get(email)
    if not user:
        # Intentionally leaks existence — another vuln, but not the focus here
        return "No such user", 404

    # Generate a random 6-digit OTP (zero-padded string)
    otp = f"{random.randint(0, 999999):06d}"

    # Store with a 10-minute window (seconds since epoch)
    OTP_STORE[user["id"]] = {
        "otp":     otp,
        "expires": time.time() + 600,
        "used":    False,
    }

    # Simulated send — print to console
    print(f"\n[OTP EMAIL TO {email}]\nYour OTP is: {otp}\n")

    return (
        "OTP sent to your email address.<br>"
        "(Lab note: check the server console for the OTP value)"
    ), 200


@app.route("/verify-otp", methods=["POST"])
def verify_otp():
    """
    Verification endpoint — deliberately has NO rate-limiting,
    NO account lockout, and NO CAPTCHA (for brute-force demo).
    """
    email = request.form.get("email", "")
    otp   = request.form.get("otp", "")

    user = USERS.get(email)
    if not user:
        return "No such user", 404

    stored = OTP_STORE.get(user["id"])
    if not stored:
        return "No OTP requested", 400

    # Intentionally no rate-limit check here
    if stored["otp"] == otp:
        return "password reset allowed", 200
    return "Invalid OTP", 401


# ── Debug helper (lab only — never ship this) ────────────────────────────────
@app.route("/debug/otp")
def debug_otp():
    """Exposes current OTP so you can verify the brute-force found the right one."""
    out = {}
    for uid, data in OTP_STORE.items():
        out[str(uid)] = data
    return jsonify(out)


if __name__ == "__main__":
    print("=" * 60)
    print("  CSF Assignment — Vulnerable Reset Lab")
    print("  URL: http://127.0.0.1:5000")
    print("  Test account: victim@example.com")
    print("=" * 60)
    app.run(debug=True, port=5000)
