#!/usr/bin/env python3
"""
Mawj Relay — CTF Solve Script
Flag: 0xV01D{push_receiver_xor_is_not_crypto}
"""
import hashlib
import zipfile
import io

# ---------- 1. Đọc file ----------
with open("mawj.zip", "rb") as f:
    with zipfile.ZipFile(f) as z:
        apk_bytes = z.read("kizcjo.apk")

with zipfile.ZipFile(io.BytesIO(apk_bytes)) as apk:
    bin_data = apk.read("assets/push_routes.bin")

# ---------- 2. Đọc hints từ DEX ----------
with zipfile.ZipFile(io.BytesIO(apk_bytes)) as apk:
    dex = apk.read("classes.dex")

# DEX là plain text ngụy trang
text = dex[0x70:].decode("utf-8", errors="replace")
print("[DEX hints]")
print(text)

# ---------- 3. Xây dựng key ----------
action = "com.void.echo.PUSH"
label  = "EchoPush"
key    = hashlib.sha256(f"{action}:{label}".encode()).digest()
print(f"[Key] SHA-256({action}:{label}) = {key.hex()}")

# ---------- 4. Parse binary ----------
magic   = bin_data[:6]   # b'VPUSH1'
payload = bin_data[8:]   # bỏ qua 6-byte magic + 2-byte padding
print(f"[Magic] {magic}, payload length = {len(payload)} bytes")

# ---------- 5. Brute-force key offset ----------
best_offset, best_score = 0, 0
for offset in range(32):
    dec = bytes([payload[i] ^ key[(i + offset) % 32] for i in range(len(payload))])
    score = sum(1 for b in dec if 32 <= b < 127)
    if score > best_score:
        best_score, best_offset = score, offset

print(f"[Best offset] {best_offset} ({best_score}/134 printable chars)")

# ---------- 6. Giải mã ----------
plaintext = bytes([payload[i] ^ key[(i + best_offset) % 32] for i in range(len(payload))])
print(f"[Plaintext] {plaintext.decode('utf-8', errors='replace')}")

import re
flag = re.search(r"0xV01D\{[^}]+\}", plaintext.decode("utf-8", errors="replace"))
if flag:
    print(f"\n[FLAG] {flag.group()}")