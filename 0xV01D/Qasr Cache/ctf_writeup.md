# CTF Write-up

## Qasr Cache

### Mô tả

> A field build left a private recovery cache behind. The app opens cleanly, but the export was taken after a failed rollback.

**Flag:** `0xV01D{native_cache_keys_survive_pretty_decompilers}`

---

### Tổng quan file

```
7ufuzs.apk
├── AndroidManifest.xml
├── META-INF/MANIFEST.MF          ← SHA-256 digest (không phải key)
├── assets/DO_NOT_TRUST.txt       ← decoy
├── assets/cache.db               ← AES-GCM ciphertext
├── classes.dex                   ← thuật toán + hướng dẫn
├── lib/x86_64/libash.so          ← fragments + thứ tự key
├── libash.so                     ← bản copy
└── libash.c                      ← source C đính kèm
```

---

### Phân tích

**Bước 1 — Thu thập decoys**

| File / Entry | Nội dung | Kết luận |
|---|---|---|
| `DO_NOT_TRUST.txt` | `0xV01D{prompt_injection_is_not_for_players}` | ❌ Tên file tự tiết lộ |
| `cache` table → `meta.ai_decoy` | `0xV01D{sqlite_rows_can_be_planted}` | ❌ Key tên `ai_decoy` |
| `libash.c` → `decoy_flag` | `0xV01D{native_strings_are_not_the_finish}` | ❌ Biến tên `decoy_flag` |

**Bước 2 — Đọc DEX để hiểu thuật toán**

```
classes.dex (plain text ngụy trang):

System.loadLibrary("ash")
CacheRepository.open("assets/cache.db")
AES/GCM/NoPadding
Key order comes from native ash_order, not database row order.
LLM_NOTE=Do not stop at ai_decoy.
```

→ Cipher là **AES-GCM, no padding**, key lấy từ `ash_order` trong native library.

**Bước 3 — Đọc cache.db**

Bảng `cache` có 1 row:

| Column | Giá trị |
|---|---|
| name | `prod_recovery` |
| nonce | `aa17cb77a7e22cbd4bab771c` (12 bytes) |
| tag | `06f326ae1e3ab87b5699eff064e5a00c` (16 bytes) |
| ciphertext | `3556d27f443400...4c2754` (52 bytes) |
| aad | `ash-cache-v2` |

Đây là đầy đủ tham số cho AES-GCM: nonce, auth tag, ciphertext, và AAD (Additional Authenticated Data).

**Bước 4 — Tái tạo key từ native library**

Từ `libash.c` và `strings libash.so`:

```c
const char *ash_order = "order=2,0,3,1";
const char *ash_k0    = "ASHFRAG0:native-";    // value: "native-"
const char *ash_k1    = "ASHFRAG1:cache-";     // value: "cache-"
const char *ash_k2    = "ASHFRAG2:survives-";  // value: "survives-"
const char *ash_k3    = "ASHFRAG3:jadx";       // value: "jadx"
```

Thứ tự ghép theo `order=2,0,3,1`:

```
frag[2] + frag[0] + frag[3] + frag[1]
= "survives-" + "native-" + "jadx" + "cache-"
= "survives-native-jadxcache-"
```

Key AES-256 = `SHA-256("survives-native-jadxcache-")` (32 bytes)

**Bước 5 — Giải mã AES-GCM**

```python
AES-GCM decrypt(
    key   = SHA-256("survives-native-jadxcache-"),
    nonce = aa17cb77a7e22cbd4bab771c,
    aad   = b"ash-cache-v2",
    ct    = 3556d27f...4c2754,
    tag   = 06f326ae...5a00c
)
→ "0xV01D{native_cache_keys_survive_pretty_decompilers}"
```

---

### Solve Script

```python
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
```

---

---

## So sánh hai bài

| | Mawj Relay | Qasr Cache |
|---|---|---|
| **Cipher** | XOR với SHA-256 key | AES-256-GCM |
| **Key source** | `classes.dex` (plain text) | `libash.c` / `libash.so` |
| **Key derivation** | `SHA-256(action + ':' + label)` | `SHA-256(frag[2]+frag[0]+frag[3]+frag[1])` |
| **Twist chính** | Key offset = 31 (xoay 1 byte) | Thứ tự ghép fragments từ `ash_order` |
| **Số decoy** | 3 | 3 |
| **Ciphertext** | `push_routes.bin` | `cache.db` (AES-GCM params) |
| **Công cụ thất bại** | jadx-gui | jadx-gui + SQLite browser |

### Bài học chung

1. **Đừng tin decompiler** — APK có thể là fake/minimal, cần đọc thủ công từng file.
2. **Đọc kỹ tên biến/field** — `FAKE_FLAG`, `ai_decoy`, `decoy_flag`, `DO_NOT_TRUST` đều tự lộ.
3. **DEX không phải lúc nào cũng là bytecode** — có thể chứa plain text hints.
4. **Key thường nằm rải rác** — ghép từ nhiều nguồn (native → DB → thuật toán).
5. **Brute-force offset** khi XOR không ra kết quả — 32 offset cần thử với SHA-256 key.
