# CTF Write-up: lfstream — Crypto

> **Challenge:** lfstream  
> **Category:** Crypto  
> **Description:** *"PRNGs are only bad ciphers because everyone knows the parameters. If you keep them a secret that's the key!"*  
> **File:** `flag.png.enc_lfsr`

---

## Tổng quan

File `flag.png` được mã hóa bằng cách XOR từng byte với keystream sinh ra từ một **32-bit Galois LFSR**. Người ra đề giấu state khởi tạo và feedback mask — đây chính là "key". Nhiệm vụ của ta là khôi phục lại hai tham số này và giải mã ra ảnh gốc.

---

## Phân tích file

```
File: flag.png.enc_lfsr
Size: 2,757,494 bytes
Type: raw binary (encrypted data)
```

Với tên file `.enc_lfsr`, ta biết ngay:
1. File gốc là một ảnh PNG.
2. Phương pháp mã hóa: XOR với keystream từ LFSR.

---

## Kiến thức nền

### XOR Stream Cipher

Mã hóa XOR stream cipher hoạt động đơn giản:

```
ciphertext[i] = plaintext[i] XOR keystream[i]
```

Suy ra:

```
keystream[i] = ciphertext[i] XOR plaintext[i]
```

→ Nếu biết một phần plaintext, ta tính ngược được keystream tại các vị trí đó.

### 32-bit Galois LFSR

**LFSR (Linear Feedback Shift Register)** là thanh ghi dịch có phản hồi tuyến tính. **Galois LFSR 32-bit** hoạt động theo quy tắc:

```
if (state & 1):
    next_state = (state >> 1) XOR mask
else:
    next_state = state >> 1
```

Mỗi bước tạo ra 4 bytes keystream (toàn bộ 32-bit state). Với file ~2.7MB, LFSR chạy khoảng 689,374 bước.

**Bảo mật:** Chỉ an toàn khi `state` khởi tạo và `mask` được giữ bí mật. Nếu biết đủ plaintext, ta có thể khôi phục cả hai tham số.

---

## Hướng tấn công: Known Plaintext Attack (KPA)

### Bước 1 — Thu thập Known Plaintext

PNG có cấu trúc header **cố định hoàn toàn** tại đầu file:

| Offset | Bytes (hex) | Ý nghĩa |
|--------|-------------|---------|
| 0–7    | `89 50 4E 47 0D 0A 1A 0A` | PNG magic bytes |
| 8–11   | `00 00 00 0D` | IHDR chunk length (luôn = 13) |
| 12–15  | `49 48 44 52` | Chunk type "IHDR" |

16 bytes đầu hoàn toàn **xác định với mọi file PNG hợp lệ**.

```python
known_plain = bytes([
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,  # PNG magic
    0x00, 0x00, 0x00, 0x0D,                            # IHDR length
    0x49, 0x48, 0x44, 0x52,                            # "IHDR"
])
```

### Bước 2 — Trích xuất Keystream

XOR ciphertext với known plaintext:

```python
ciphertext = open('flag.png.enc_lfsr', 'rb').read()
keystream_bytes = bytes([ciphertext[i] ^ known_plain[i] for i in range(16)])
# → 07 41 88 a5 81 20 c4 42  40 90 62 21 a2 c8 31 00
```

### Bước 3 — Nhận diện cấu trúc Galois LFSR

Nhìn vào các keystream **word 32-bit** liên tiếp (big-endian):

```
word0 = 0x074188a5
word1 = 0x8120c442
word2 = 0x40906221
word3 = 0xa2c83100
```

Kiểm tra quan hệ Galois LFSR: `word1 = (word0 >> 1) XOR mask` khi `word0 & 1 == 1`:

```python
mask = (word0 >> 1) ^ word1
# = (0x074188a5 >> 1) ^ 0x8120c442
# = 0x03a0c452 ^ 0x8120c442
# = 0x82800010
```

**Xác minh:**

```python
def next_state(s, mask):
    return (s >> 1) ^ (mask if s & 1 else 0)

next_state(word1, mask) == word2  # True ✓
next_state(word2, mask) == word3  # True ✓
```

**→ Tìm ra: `mask = 0x82800010`**

### Bước 4 — Xác minh thêm với byte 26–28

PNG IHDR còn có các trường cố định tại byte 26–28 (compression=0, filter=0, interlace=0 hoặc 1). Ta kiểm tra keystream được tạo ra có khớp với `data[26] XOR 0x00` không:

```python
state = word0
for _ in range(6):  # advance đến state tạo ra bytes 24–27
    state = next_state(state, mask)
state_bytes = struct.pack('>I', state)
# state_bytes[2] == ciphertext[26] ^ 0x00  ✓
# state_bytes[3] == ciphertext[27] ^ 0x00  ✓
```

Xác nhận hoàn toàn — đây là đúng cấu trúc Galois LFSR với `mask = 0x82800010`.

### Bước 5 — Giải mã toàn bộ file

Sinh lại keystream và XOR với ciphertext:

```python
import struct

state = 0x074188a5  # initial state
mask  = 0x82800010  # feedback mask

result = bytearray(len(ciphertext))
i = 0
while i < len(ciphertext):
    ks = struct.pack('>I', state)
    for j in range(min(4, len(ciphertext) - i)):
        result[i+j] = ciphertext[i+j] ^ ks[j]
    state = (state >> 1) ^ (mask if state & 1 else 0)
    i += 4

with open('flag.png', 'wb') as f:
    f.write(result)
```

**Kết quả:** PNG 1536×1024, 8-bit RGBA — ảnh flag hiện ra.

---

## Tóm tắt timeline tấn công

```
flag.png.enc_lfsr
        │
        ▼
[1] Known Plaintext Attack
    PNG header (16 bytes) → 4 keystream words
        │
        ▼
[2] Phân tích cấu trúc keystream
    Detect Galois LFSR: word[n+1] = (word[n] >> 1) XOR mask
        │
        ▼
[3] Recover parameters
    initial_state = 0x074188a5
    mask          = 0x82800010
        │
        ▼
[4] Sinh lại toàn bộ keystream và XOR
        │
        ▼
    flag.png  ✓
```

---

## Bài học

| Điểm yếu | Giải thích |
|----------|-----------|
| **Known Plaintext** | PNG header hoàn toàn cố định → attacker lấy được keystream miễn phí |
| **LFSR không an toàn** | Chỉ cần 2 word liên tiếp của keystream là đủ để recover mask |
| **Output toàn bộ state** | Mỗi bước leak 32 bits → cực kỳ dễ phân tích |
| **Không có IV/nonce** | Dùng lại state từ đầu mỗi lần → deterministic và predictable |

> **Kết luận:** LFSR, dù giấu tham số, vẫn không phải CSPRNG. Bài này minh họa rõ tại sao không bao giờ dùng LFSR đơn thuần làm stream cipher trong thực tế.

---

## Code giải hoàn chỉnh

```python
#!/usr/bin/env python3
"""
CTF Write-up: lfstream
Giải mã file PNG bị mã hóa bằng 32-bit Galois LFSR.
Attack: Known Plaintext Attack trên PNG header.
"""

import struct


def next_state(state: int, mask: int) -> int:
    """Galois LFSR: dịch phải 1 bit, XOR mask nếu LSB = 1."""
    return (state >> 1) ^ (mask if state & 1 else 0)


def recover_lfsr_params(ciphertext: bytes) -> tuple[int, int]:
    """
    Khôi phục (initial_state, mask) từ known plaintext PNG header.

    PNG header cố định (16 bytes đầu):
      89 50 4E 47 0D 0A 1A 0A  <- magic
      00 00 00 0D 49 48 44 52  <- IHDR chunk header
    """
    known_plain = bytes([
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    ])

    # Tính keystream 4 words đầu
    ks_bytes = bytes([ciphertext[i] ^ known_plain[i] for i in range(16)])
    words = struct.unpack('>4I', ks_bytes)
    print(f"[*] Keystream words: {[hex(w) for w in words]}")

    # word0 là initial state
    initial_state = words[0]

    # Derive mask: word1 = (word0 >> 1) XOR mask  (vì word0 & 1 == 1)
    assert words[0] & 1 == 1, "LSB of word0 must be 1 to derive mask"
    mask = (words[0] >> 1) ^ words[1]

    # Xác minh với word2, word3
    assert next_state(words[1], mask) == words[2], "Verification failed (word2)"
    assert next_state(words[2], mask) == words[3], "Verification failed (word3)"
    print(f"[*] initial_state = {hex(initial_state)}")
    print(f"[*] mask          = {hex(mask)}")
    print(f"[+] LFSR parameters verified against 4 words ✓")

    return initial_state, mask


def decrypt(ciphertext: bytes, initial_state: int, mask: int) -> bytes:
    """Sinh lại keystream và XOR để giải mã."""
    n = len(ciphertext)
    result = bytearray(n)
    state = initial_state
    i = 0
    while i < n:
        ks = struct.pack('>I', state)
        chunk = min(4, n - i)
        for j in range(chunk):
            result[i + j] = ciphertext[i + j] ^ ks[j]
        state = next_state(state, mask)
        i += 4
    return bytes(result)


def main():
    import sys
    input_file  = sys.argv[1] if len(sys.argv) > 1 else 'flag.png.enc_lfsr'
    output_file = sys.argv[2] if len(sys.argv) > 2 else 'flag.png'

    print(f"[*] Reading {input_file}...")
    ciphertext = open(input_file, 'rb').read()
    print(f"[*] File size: {len(ciphertext):,} bytes")

    # Bước 1 & 2: KPA + recover LFSR params
    initial_state, mask = recover_lfsr_params(ciphertext)

    # Bước 3: Giải mã
    print(f"[*] Decrypting...")
    plaintext = decrypt(ciphertext, initial_state, mask)

    # Kiểm tra PNG magic
    PNG_MAGIC = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
    assert plaintext[:8] == PNG_MAGIC, "Output is not a valid PNG!"
    w, h = struct.unpack('>II', plaintext[16:24])
    print(f"[+] Valid PNG: {w}x{h} px, bit_depth={plaintext[24]}, color_type={plaintext[25]}")

    open(output_file, 'wb').write(plaintext)
    print(f"[+] Saved to {output_file}")


if __name__ == '__main__':
    main()
```

### Cách chạy

```bash
python3 solve.py flag.png.enc_lfsr flag.png
```

**Output mẫu:**
```
[*] Reading flag.png.enc_lfsr...
[*] File size: 2,757,494 bytes
[*] Keystream words: ['0x74188a5', '0x8120c442', '0x40906221', '0xa2c83100']
[*] initial_state = 0x74188a5
[*] mask          = 0x82800010
[+] LFSR parameters verified against 4 words ✓
[*] Decrypting...
[+] Valid PNG: 1536x1024 px, bit_depth=8, color_type=6
[+] Saved to flag.png
```
