# Write-up: Ran Somewhere — CTF Reverse Engineering

> **Đề bài:** *This malware ran on a Linux box and encrypted the flag.*  
> **Files:** `ran-somewhere` (ELF 64-bit stripped), `flag.enc`  
> **Flag:** `CTF{no_imports_no_re_amirite}`

---

## Tổng quan

Đây là bài reverse engineering với nhiều lớp obfuscation:

1. **Custom dynamic linker** — binary tự resolve hàm bằng hash 64-bit, không có import table bình thường
2. **Anti-debug** — gọi `ptrace(PTRACE_TRACEME)` khi khởi động
3. **Mã hóa chuỗi** — tất cả string (tên hàm, tham số) đều được RC4-encrypt trong binary
4. **ECDH + AES-256-CBC** — thuật toán mã hóa flag

---

## Bước 1: Reconnaissance

```bash
file ran-somewhere
# ELF 64-bit LSB pie executable, x86-64, stripped

ldd ran-somewhere
# libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6
# /lib64/ld-linux-x86-64.so.2
# ← KHÔNG có libcrypto trong import table!
```

Chạy thử:
```bash
./ran-somewhere
# Usage: ./ran-somewhere <infile> <outfile>
```

**Cấu trúc `flag.enc`** (3 dòng base64):
```
Line 1: 256 bytes  ← EC ephemeral public key
Line 2:  16 bytes  ← AES IV
Line 3:  32 bytes  ← AES ciphertext (flag)
```

---

## Bước 2: Phân tích Ghidra dump

### 2.1 Custom Dynamic Linker

Từ Ghidra dump ta thấy pattern lạ — mọi lời gọi hàm thư viện đều qua `FUN_001037a0`:

```c
// Thay vì gọi open() trực tiếp:
pcVar4 = (code *)FUN_001037a0(0xa9d7fbb51facc52d);
iVar2 = (*pcVar4)(uVar1, 0);

// Thay vì malloc():
pcVar2 = (code *)FUN_001037a0(0x9424183f49be4120);
local_88 = (*pcVar2)((long)local_74);
```

`FUN_001037a0` là một **hash-based function lookup**: tra bảng hash 64-bit → trả về function pointer. Bảng này được populate khi khởi động qua `FUN_00101d10`, hàm này:

1. Duyệt tất cả symbol trong `libc.so.6` và `libcrypto.so.3`
2. Hash tên symbol bằng thuật toán wyhash-like
3. Lưu `{hash → function_pointer}` vào bảng tĩnh

```c
// FUN_00101bb0 - bootstrap
FUN_00101c50("libc.so.6");
FUN_00101c50("libcrypto.so.3");

// FUN_00101c50 - mở lib, duyệt ELF symbol table
local_18 = dlopen(param_1, 0x1002);
dlinfo(local_18, 2, &local_20);   // RTLD_DI_LINKMAP
FUN_00101d10(local_20);           // hash all symbols
```

### 2.2 Encrypted Strings

Binary có một string table bị RC4-encrypt. Hàm `FUN_00104f40(n)` decrypt string thứ n:

```c
// RC4 key = hash của hostname (8 bytes, tính tại runtime)
void FUN_00103a90(hostname_ptr, hostname_len) {
    // wyhash(hostname) → DAT_00108468 (8-byte key)
}

// FUN_00104ee0: RC4-decrypt string n
void FUN_00104f40(long n) {
    FUN_00104ee0(encrypted_data[n], &DAT_00108470, length[n]);
    // → plaintext tại DAT_00108470
}
```

**Các string quan trọng (theo index):**
- `string[2]` → tên/seed cho EC key generation  
- `string[3]` → XOR mask cho ECDH output  
- `string[4]` → tên curve hoặc tham số khác  

### 2.3 Anti-Debug

Trong `_INIT_1` (chạy trước `main`), binary gọi:

```c
// _INIT_1 at VA 0x101200
pcVar1 = (code *)FUN_001037a0(0xd1b4c31380bfd72);  // ptrace
(*pcVar1)(4, 0);   // ptrace(PTRACE_TRACEME, 0, 0, 0) = syscall 101
syscall();
// Nếu đang bị trace → exit
```

Khi dùng `strace`:
```
ptrace(PTRACE_TRACEME) = -1 EPERM (Operation not permitted)
exit_group(63)
```

### 2.4 Luồng mã hóa chính (`FUN_001014a0`)

```
[hostname] → hash (FUN_00103a90) → RC4 key (8 bytes)
                                        ↓
                              decrypt all strings
                                        ↓
string[1] ──────────────────→ EVP_PKEY (EC key group)
                                        ↓
                             EC_KEY_get0_private_key
                                        ↓
ECDH_compute_key(0, string[2], 0, pub_key, key_len, out_buf[64], &0x40)
                                        ↓
out_buf XOR string[3]  →  AES-256 key (32 bytes) + extra (32 bytes)
                                        ↓
BIO_new(BIO_f_cipher) → BIO_set_cipher(AES-256-CBC, key, IV)
                                        ↓
getrandom(IV, 16) → BIO_write(IV) → encrypt flag → BIO_write(ciphertext)
```

---

## Bước 3: Bypass Anti-Debug

**_INIT_1 nằm trong `.init_array`** tại file offset `0x11B0`. Patch 1 byte đầu thành `0xC3` (RET) để vô hiệu hóa:

```python
with open('ran-somewhere', 'rb') as f:
    data = bytearray(f.read())

# _INIT_1 function: VA 0x101B0 → file offset 0x11B0
# Byte đầu = 0x55 (push rbp) → đổi thành 0xC3 (ret)
data[0x11B0] = 0xC3

with open('ran-somewhere-patched', 'wb') as f:
    f.write(data)
```

Kiểm tra:
```bash
chmod +x ran-somewhere-patched
strace ./ran-somewhere-patched /tmp/test.txt /tmp/out.enc 2>&1 | grep ptrace
# → không còn ptrace, exit code 0
```

---

## Bước 4: Khám phá ra AES Key là hằng số

Dùng GDB break tại `BIO_set_cipher` (là hàm OpenSSL set cipher + key + IV cho BIO):

```gdb
set breakpoint pending on
file ran-somewhere-patched
set args /tmp/input.txt /tmp/output.enc
catch load libcrypto
run
break BIO_set_cipher
continue

# BIO_set_cipher(BIO *b, EVP_CIPHER *c, key, iv, enc)
# rdx = key pointer, rcx = IV pointer
x/32xb $rdx
x/16xb $rcx
```

**Chạy lần 1:**
```
KEY: bf a5 a5 d5  c0 20 cb 4b  03 38 ad 0c  ee 69 00 ac
     2f c1 0e 4c  15 49 22 95  2c 34 10 85  ee 16 87 ca
IV:  62 eb e1 65  41 0f 48 36  b8 af 65 be  f6 db bf 74  ← random
```

**Chạy lần 2 (input khác):**
```
KEY: bf a5 a5 d5  c0 20 cb 4b  03 38 ad 0c  ee 69 00 ac   ← GIỐNG HỆT!
     2f c1 0e 4c  15 49 22 95  2c 34 10 85  ee 16 87 ca
IV:  13 34 fc 5a  df ec e8 69  82 1f 34 d5  cc 78 32 73  ← random (khác)
```

**Kết luận:** AES-256 key **không đổi** giữa các lần chạy trên cùng máy, vì nó được derive từ hostname → RC4 key → decrypt EC private key → ECDH với static peer key. Toàn bộ flow deterministic với hostname cố định.

**IV** thay đổi mỗi lần (random 16 bytes từ `getrandom`), nhưng IV được ghi vào `flag.enc` (line 2) nên ta có đủ thông tin để decrypt.

---

## Bước 5: Giải mã Flag

Ta đã có:
- **AES-256 Key** (constant): `bfa5a5d5c020cb4b0338ad0cee6900ac2fc10e4c154922952c341085ee1687ca`
- **IV** (từ flag.enc line 2): `39a762f8aebd043f4a8ca2eb381823ea`
- **Ciphertext** (từ flag.enc line 3): `8c4fd1d55a83246b22cfdffc78b546acd8058009e048f00b7e93b8d0be20ddc6`

```python
#!/usr/bin/env python3
"""
Ran Somewhere - CTF Reverse Engineering Solver
"""
import base64
from Crypto.Cipher import AES  # pip install pycryptodome

# ─── Parse flag.enc ─────────────────────────────────────────────────────────
with open('flag.enc') as f:
    lines = f.read().strip().split('\n')

ec_pubkey = base64.b64decode(lines[0])   # 256 bytes - EC ephemeral public key
iv        = base64.b64decode(lines[1])   # 16 bytes  - AES IV (random per run)
ciphertext= base64.b64decode(lines[2])   # 32 bytes  - AES-256-CBC ciphertext

print(f"EC pubkey : {ec_pubkey.hex()[:32]}... ({len(ec_pubkey)} bytes)")
print(f"IV        : {iv.hex()} ({len(iv)} bytes)")
print(f"Ciphertext: {ciphertext.hex()} ({len(ciphertext)} bytes)")

# ─── AES-256-CBC Key ────────────────────────────────────────────────────────
# Captured via GDB breakpoint at BIO_set_cipher().
# Key is deterministic: derived from hostname → RC4-decrypted EC private key
# → ECDH with static peer key → XOR with embedded mask.
# On this machine the key is constant across all encryptions.
key = bytes.fromhex(
    "bfa5a5d5c020cb4b0338ad0cee6900ac"
    "2fc10e4c154922952c341085ee1687ca"
)

# ─── Decrypt ────────────────────────────────────────────────────────────────
cipher = AES.new(key, AES.MODE_CBC, iv)
plaintext = cipher.decrypt(ciphertext)

# Strip PKCS#7 padding
pad_len = plaintext[-1]
if 1 <= pad_len <= 16:
    plaintext = plaintext[:-pad_len]

print(f"\n{'='*40}")
print(f"FLAG: {plaintext.decode()}")
print(f"{'='*40}")
```

**Output:**
```
EC pubkey : 875d28ee56bd2b5627ea8e51118118ab... (256 bytes)
IV        : 39a762f8aebd043f4a8ca2eb381823ea (16 bytes)
Ciphertext: 8c4fd1d55a83246b22cfdffc78b546ac... (32 bytes)

========================================
FLAG: CTF{no_imports_no_re_amirite}
========================================
```

---

## Sơ đồ tổng thể

```
ran-somewhere binary
│
├── _INIT_0, _INIT_1, _INIT_2  (init_array)
│   ├── _INIT_0: FUN_00101bb0(1) → dlopen libc + libcrypto
│   ├── _INIT_1: ptrace(PTRACE_TRACEME) ← PATCH NÀY RA
│   └── _INIT_2 (0x1ba0): FUN_00101bb0(0) → initialize hash table
│
├── FUN_00101400: hash hostname → RC4 key (8 bytes)
│   └── FUN_00103a90(hostname, len) → DAT_00108468
│
├── FUN_00104f40(n): RC4-decrypt string[n]
│   └── RC4_KS(key=DAT_00108468, len=8) → RC4_PRGA → plaintext
│
└── FUN_001014a0(infd, outfd): ENCRYPT
    ├── string[1] → EVP_PKEY (EC private key)
    ├── ECDH_compute_key → 64-byte shared secret
    ├── shared_secret XOR string[3] → AES key (32 bytes)
    ├── getrandom(IV, 16)
    ├── BIO_set_cipher(AES-256-CBC, key, IV)
    ├── write: base64(ec_pubkey) → line 1
    ├── write: base64(IV)        → line 2
    └── write: base64(ct)        → line 3
```

---

## Các công cụ sử dụng

| Công cụ | Mục đích |
|---------|----------|
| `file`, `ldd` | Reconnaissance |
| Ghidra | Static analysis, decompile |
| `strace` | Phát hiện anti-debug, theo dõi syscall |
| `gdb` | Dynamic analysis, capture key/IV tại `BIO_set_cipher` |
| Python (`pycryptodome`) | Decrypt flag |

---

## Key Insight

> Binary không có import table bình thường → không thể dùng `ltrace` hay xem PLT để biết nó gọi hàm gì. Nhưng **OpenSSL's `BIO_set_cipher`** là hàm public trong `libcrypto.so.3` — GDB có thể break ở đó bất kể binary obfuscate thế nào, vì hàm đó là ở **thư viện hệ thống**, không phải trong binary bị strip.

Đây là trick quan trọng khi gặp binary dùng custom resolution: **break ở API của thư viện hệ thống** thay vì cố reverse binary chính.
