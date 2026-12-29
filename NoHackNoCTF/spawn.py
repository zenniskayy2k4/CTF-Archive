#!/usr/bin/env python3
import hashlib
import sys
import time
import requests

BASE = sys.argv[1].rstrip("/")
NAME_HINT = sys.argv[2].lower() if len(sys.argv) >= 3 else None

s = requests.Session()
headers = {"Content-Type": "application/json"}


def leading_zero_bits(d: bytes, bits: int) -> bool:
    full = bits // 8
    rest = bits % 8

    if any(x != 0 for x in d[:full]):
        return False

    if rest == 0:
        return True

    return (d[full] >> (8 - rest)) == 0


def api(method, path, **kwargs):
    r = s.request(method, BASE + path, headers=headers, timeout=60, **kwargs)
    try:
        data = r.json()
    except Exception:
        print("[!] non-json response:")
        print(r.status_code, r.text[:500])
        r.raise_for_status()
        raise

    if not r.ok:
        raise RuntimeError(f"{method} {path} failed: HTTP {r.status_code}: {data}")

    return data


print("[*] health")
print(api("GET", "/api/health"))

print("[*] challenges")
chals = api("GET", "/api/challenges")["challenges"]

for c in chals:
    print(f"- id={c['id']!r} name={c.get('name')!r} enabled={c.get('enabled')} available={c.get('available')}")

candidates = [
    c for c in chals
    if c.get("enabled") and c.get("available")
]

if NAME_HINT:
    candidates = [
        c for c in candidates
        if NAME_HINT in c.get("id", "").lower() or NAME_HINT in c.get("name", "").lower()
    ]

if not candidates:
    raise SystemExit("[-] no enabled/available challenge matched")

chal = candidates[0]
cid = chal["id"]
print(f"[+] selected challenge: {cid} / {chal.get('name')}")

print("[*] requesting pow")
pow_chal = api("POST", "/api/pow", json={"challenge": cid})
token = pow_chal["token"]
difficulty = int(pow_chal["difficulty_bits"])
print(f"[+] pow token={token!r}, difficulty={difficulty}")

print("[*] solving pow")
nonce = 0
start = time.time()

while True:
    d = hashlib.sha256(f"{token}:{nonce}".encode()).digest()
    if leading_zero_bits(d, difficulty):
        break

    nonce += 1

    if nonce % 200000 == 0:
        elapsed = max(time.time() - start, 0.001)
        print(f"    tried={nonce:,}, rate={nonce/elapsed:,.0f}/s")

print(f"[+] pow solved: nonce={nonce}")

print("[*] starting instance")
created = api("POST", "/api/instances", json={
    "challenge": cid,
    "pow": {
        "token": token,
        "nonce": str(nonce),
    },
})
print("[+] create response:")
print(created)

print("[*] polling instances")
for _ in range(10):
    data = api("GET", "/api/instances")
    instances = data.get("instances", [])
    if instances:
        for inst in instances:
            print()
            print(f"[+] instance: {inst.get('challenge_name') or inst.get('challenge_id')}")
            print(f"    status: {inst.get('status')}")
            print(f"    expires: {inst.get('expires_at_iso')}")
            for conn in inst.get("connections", []):
                print(f"    {conn.get('label') or conn.get('name')}: {conn.get('value')}")
        break

    time.sleep(2)
else:
    print("[!] no instance appeared yet")