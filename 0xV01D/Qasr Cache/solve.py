#!/usr/bin/env python3
"""
Qasr Cache — CTF Solve Script
Flag: 0xV01D{native_cache_keys_survive_pretty_decompilers}
"""
import hashlib
import sqlite3
import zipfile
import io
import re
import tempfile
import os
from Crypto.Cipher import AES

# ---------- 1. Extract APK ----------
with open("7ufuzs.apk", "rb") as f:
    apk_bytes = f.read()

with zipfile.ZipFile(io.BytesIO(apk_bytes)) as apk:
    db_bytes = apk.read("assets/cache.db")
    dex_data = apk.read("classes.dex")
    so_data  = apk.read("lib/x86_64/libash.so")

# ---------- 2. Đọc DEX hints ----------
dex_text = dex_data[0x70:].decode("utf-8", errors="replace")
print("[DEX]")
print(dex_text)

# ---------- 3. Đọc strings từ .so ----------
printable = re.findall(rb'[ -~]{4,}', so_data)
print("[.so strings]")
for s in printable:
    print(" ", s.decode("ascii", errors="replace"))

# ---------- 4. Parse fragments từ .so ----------
frag_map = {}
order_seq = None

for s in printable:
    s = s.decode("ascii", errors="replace")
    m = re.match(r'ASHFRAG(\d):(.+)', s)
    if m:
        frag_map[int(m.group(1))] = m.group(2)
    if s.startswith("order="):
        order_seq = list(map(int, s[6:].split(",")))

print(f"\n[Fragments] {frag_map}")
print(f"[Order]     {order_seq}")

# ---------- 5. Ghép key material ----------
assembled = "".join(frag_map[i] for i in order_seq)
print(f"[Assembled] {repr(assembled)}")

key = hashlib.sha256(assembled.encode()).digest()
print(f"[AES key]   {key.hex()}")

# ---------- 6. Đọc cache.db ----------
with tempfile.NamedTemporaryFile(delete=False, suffix=".db") as tmp:
    tmp.write(db_bytes)
    tmp_path = tmp.name

conn = sqlite3.connect(tmp_path)
row = conn.execute(
    "SELECT nonce, tag, ciphertext, aad FROM cache WHERE name='prod_recovery'"
).fetchone()
conn.close()
os.unlink(tmp_path)

nonce, tag, ct_hex, aad = row
nonce = bytes.fromhex(nonce)
tag   = bytes.fromhex(tag)
ct    = bytes.fromhex(ct_hex)
aad   = aad.encode()

print(f"\n[DB] nonce={nonce.hex()}, tag={tag.hex()}")
print(f"[DB] aad={aad}, ct_len={len(ct)} bytes")

# ---------- 7. AES-GCM Decrypt ----------
cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
cipher.update(aad)
plaintext = cipher.decrypt_and_verify(ct, tag)

print(f"\n[Plaintext] {plaintext.decode()}")
flag = re.search(r"0xV01D\{[^}]+\}", plaintext.decode())
if flag:
    print(f"\n[FLAG] {flag.group()}")