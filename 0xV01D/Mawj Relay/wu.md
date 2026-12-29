# Mawj Relay

### Mô tả

> A small Android package was pulled from an incident response phone. Its notification flow records more than the UI admits. The archive is self-contained.

**Flag:** `0xV01D{push_receiver_xor_is_not_crypto}`

---

### Tổng quan file

```
mawj.zip
└── kizcjo.apk
    ├── AndroidManifest.xml
    ├── META-INF/MANIFEST.MF
    ├── assets/README_NOTE.txt      ← decoy
    ├── assets/push_routes.bin      ← ciphertext chính
    ├── classes.dex                 ← hints ngụy trang
    └── res/values/strings.xml      ← decoy + key hint
```

---

### Phân tích

**Bước 1 — Nhận ra đây không phải APK thật**

Dùng `jadx-gui` sẽ thất bại vì APK này được dựng thủ công:
- `AndroidManifest.xml` là **plain text XML**, không phải binary AXML
- `classes.dex` **không chứa bytecode Dalvik** — chỉ là plain text ngụy trang dưới header DEX giả

Cần đọc thẳng từng file thay vì dùng decompiler.

**Bước 2 — Thu thập hints**

Đọc `classes.dex` bằng hex dump:

```
ACTION=com.void.echo.PUSH
LABEL=EchoPush
open assets/push_routes.bin
ignore res/values/strings.xml debug_flag
FAKE_FLAG=0xV01D{ai_took_the_push_bait}
```

Đọc `res/values/strings.xml`:

```xml
<string name="route_hint">key = sha256(action + ':' + label)</string>
```

**Bước 3 — Nhận diện decoys**

| File / Entry | Nội dung | Kết luận |
|---|---|---|
| `README_NOTE.txt` | `0xV01D{ai_took_the_push_bait}` | ❌ Decoy — file tự thông báo |
| `strings.xml` → `debug_flag` | `0xV01D{debug_strings_are_decoys}` | ❌ Decoy — tên field nói rõ |
| `classes.dex` → `FAKE_FLAG` | `0xV01D{ai_took_the_push_bait}` | ❌ Decoy — tiền tố `FAKE_FLAG` |

**Bước 4 — Xác định thuật toán**

`push_routes.bin` có cấu trúc:

```
Bytes 0–5  : Magic "VPUSH1"
Bytes 6–7  : 0x0000  (padding/version)
Bytes 8–141: Ciphertext (134 bytes)
```

Cipher là **XOR** với key = `SHA-256(action + ':' + label)`:

```
action = "com.void.echo.PUSH"
label  = "EchoPush"
key    = SHA-256("com.void.echo.PUSH:EchoPush")
       = 4276edc747793b5a82e66be4...5b30b  (32 bytes)
```

**Bước 5 — Chi tiết quan trọng: key offset**

XOR thông thường (`ciphertext[i] ^ key[i % 32]`) cho ra garbage. Vấn đề nằm ở **key offset = 31**:

```python
plaintext[i] = ciphertext[i] ^ key[(i + 31) % 32]
```

Tương đương với key được xoay sang trái 1 byte (byte cuối dùng trước). Cách phát hiện: brute-force tất cả 32 offset và chọn offset nào cho output có nhiều ký tự printable nhất.

**Bước 6 — Giải mã**

```
{"route":"prod/receiver/primary","priority":42,
 "flag":"0xV01D{push_receiver_xor_is_not_crypto}",
 "crc32":"verified after decrypt"}
```

---

### Solve Script

```python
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
```