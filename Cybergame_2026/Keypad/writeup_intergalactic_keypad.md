# CTF Write-Up: Intergalactic - Keypad

**Thể loại:** Reverse Engineering  
**File:** `intergalactic_keypad.exe` + `ghidra_dump.c`  
**Passcode:** `193947572935792398473`  
**Mô tả:** *Beneath a layer of arithmetic noise lies a deterministic check. Those who pass it will find themselves face-to-face with the ultimate guardian. Nothing is random to those who understand it well enough.*

---

## 1. Tổng quan

Đây là một file PE64 (Windows x64) được viết bằng C++ với giao diện Win32 keypad. Người dùng nhập một chuỗi 21 chữ số; nếu đúng, chương trình hiển thị "Correct!" và passcode này cũng là khóa giải mã file `.zip` chứa flag.

Thách thức chia làm hai lớp bảo vệ:

1. **Arithmetic noise:** Tất cả phép tính bitwise cơ bản được bọc trong hàm `void` gián tiếp, exploit quy ước gọi hàm x64 (giá trị trả về rò rỉ qua RAX).
2. **Anti-debug:** Kiểm tra debugger bằng `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, và timing attack (`QueryPerformanceCounter`).

---

## 2. Phân tích cấu trúc chương trình

### 2.1 Entry Point & WinMain

```
entry()
  └─ FUN_140001190()        ← CRT startup
       └─ FUN_1400221a0()   ← WinMain thực sự
            └─ FUN_140012440(hInstance, ...)  ← RegisterClass + CreateWindow + message loop
```

WinMain tạo cửa sổ keypad và bắt đầu message loop. Khi người dùng nhấn nút xác nhận, hàm `FUN_140013580` được gọi:

```c
void FUN_140013580(HWND hwnd) {
    FARPROC MessageBoxA = FUN_1400143c0();  // Load user32.dll!MessageBoxA dynamically
    if (FUN_1400140f0() == 0) {             // FALSE → Wrong passcode
        FUN_140013240(&msg);                // msg = "Wrong passcode"
        (*MessageBoxA)(hwnd, msg, "Result", MB_ICONERROR);
    } else {                               // TRUE → Correct!
        FUN_140013420(&msg);               // msg = "Correct!"
        (*MessageBoxA)(hwnd, msg, "Result", MB_ICONINFORMATION);
    }
}
```

### 2.2 Hàm xác thực chính: `FUN_1400140f0`

```c
ulonglong FUN_1400140f0(void) {
    // Bước 1: Kiểm tra độ dài = 21 chữ số
    if (DAT_1400231e8 != 0x15) return 0;  // 0x15 = 21

    // Bước 2: Kiểm tra từng chữ số + hash tổng
    byte result = FUN_140014270();
    if (!result) return 0;

    // Bước 3: Kiểm tra hash rolling = 0xfd4e8cd4
    uint hash = FUN_1400139b0();
    if (hash != 0xfd4e8cd4) return 0;

    // Bước 4: Anti-debug check
    bool debugDetected = FUN_1400141b0();
    if (debugDetected) { /* tạo nhiễu */ return result; }

    return result;  // Non-zero → success
}
```

---

## 3. Lớp obfuscation: Primitive functions

Đây là phần quan trọng nhất cần hiểu. Toàn bộ logic tính toán được chia nhỏ thành các hàm `void` trả về kiểu `undefined4`, khai thác việc giá trị trả về luôn nằm trong thanh ghi RAX trên x64.

| Địa chỉ Ghidra | Tên thực | Mã C thực sự |
|---|---|---|
| `FUN_1400152d0` | `NOT` | `return ~x` |
| `FUN_1400151d0` | `AND` | `return x & y` |
| `FUN_140014850` | `OR` | `return x \| y` |
| `FUN_140015340` | `XOR` | `return x ^ y` |
| `FUN_140015150` | `ADD` | `return x + y` |
| `FUN_1400152e0` | `SUB` | `return x - y` |
| `FUN_140015200` | `MUL` | `return x * y` |
| `FUN_1400152b0` | `NOR` | `return ~(x \| y)` |
| `FUN_1400153c0` | `NAND` | `return ~(x & y)` |
| `FUN_1400153e0` | `XNOR` | `return ~(x ^ y)` |
| `FUN_1400147e0` | `ROL` | `return ROL32(x, n)` |
| `FUN_140014810` | `ROR` | `return ROR32(x, n)` |
| `FUN_1400147f0` | `ROL5` | `return ROL32(x, 5)` |
| `FUN_140014800` | `ROL11` | `return ROL32(x, 11)` |
| `FUN_140014820` | `ROR3` | `return ROR32(x, 3)` |
| `FUN_140014830` | `ROR7` | `return ROR32(x, 7)` |
| `FUN_140014840` | `ROR13` | `return ROR32(x, 13)` |

---

## 4. Arithmetic Noise: Trick "số nguyên tố"

Hai hàm trông như kiểm tra số nguyên tố:

```c
bool FUN_140013450(uint n) {
    // n * n + n = n*(n+1) → tích của 2 số liên tiếp → LUÔN CHẴN
    uint x = MUL(n, n);
    x = ADD(x, n);
    return MOD(x, 1) == 0;  // LUÔN TRUE
}

bool FUN_140013550(uint n) {
    uint x = MUL(n, n);
    x = ADD(x, n);
    return MOD(x, 1) == 1;  // LUÔN FALSE
}
```

Đây là "arithmetic noise" được đề cập trong mô tả bài: `n*(n+1)` luôn chẵn, nên `FUN_140013450` luôn `true` và `FUN_140013550` luôn `false`. Hai hàm này không ảnh hưởng đến logic xác thực thực sự.

---

## 5. Logic xác thực thực sự: `FUN_140014270`

Với mỗi vị trí `i` từ 0 đến 20, chương trình:

### Bước A: Tính target values từ lookup tables

Có 5 bảng dữ liệu trong binary:

- **tableA** `[0x140026de0]`: 21 × uint32
- **tableB** `[0x140026e40]`: 21 × uint32  
- **tableC** `[0x140026ea0]`: 21 × uint32
- **tableD** `[0x140026f00]`: 21 × uint16
- **tableE** `[0x140026f40]`: 21 × uint16
- **S-box** `[0x1400231a0]`: 16 × uint32 (lookup table)

```python
# Target 24-bit: FUN_1400138e0(i)
target3 = XOR(XOR(tableA[i], tableB[i]), ROL(tableC[i], (i+9) & 0x1f))
target3 ^= FUN_140013480(i)  # hàm phụ, chỉ phụ thuộc i
target3 &= 0xffffff

# Target 16-bit: FUN_1400140a0(i)
target4 = XOR(tableD[i], tableE[i])
target4 ^= FUN_140013950(i)  # hàm phụ, chỉ phụ thuộc i
target4 &= 0xffff
```

### Bước B: Hash từng chữ số

Với chữ số `d` tại vị trí `i`:

```python
# Hash 24-bit (FUN_140013630)
v3 = complex_hash_24bit(i, d)

# Hash 16-bit (FUN_140013fa0) — với twist quan trọng!
v4_raw = complex_hash_16bit(i, d, v3)
v4 = v4_raw ^ ((v3 >> 7) & 0xffff)   # ← XOR này là bẫy dễ bỏ sót
```

### Bước C: So sánh và tính hash tổng

```python
# Điều kiện pass cho vị trí i:
if v3 == target3 and v4 == target4:
    # OK, tiếp tục

# Tích lũy hash tổng
uVar8 = ROL(uVar8, 5) + XOR(v3, (i+1) * 0x1000193)
uVar8 ^= v4 + (i+3) * 0x45d9f3b

# Sau 21 vị trí, hash tổng phải = 0xf178ad4b
```

---

## 6. Anti-Debug: `FUN_1400141b0`

```c
bool FUN_1400141b0(void) {
    BOOL remoteDebug = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &remoteDebug);
    BOOL localDebug = IsDebuggerPresent();
    bool detected = localDebug || remoteDebug;

    // Timing attack: nếu Sleep(1ms) mà thực sự mất > 1/4 giây → debugger
    LARGE_INTEGER freq, t1, t2;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t1);
    Sleep(1);
    QueryPerformanceCounter(&t2);
    if ((t2 - t1) > freq / 4) {
        detected = !(localDebug == 0 && remoteDebug == 0);
    }
    return detected;
}
```

Nếu debugger bị phát hiện, hàm trả về `true` → `FUN_1400140f0` sẽ tạo thêm vòng lặp nhiễu nhưng **vẫn trả về giá trị đúng** (đây là anti-debug không làm hỏng flow). Có thể bypass bằng cách không attach debugger và giải offline.

---

## 7. Giải offline

Vì mỗi vị trí chỉ có 10 khả năng (0–9), toàn bộ bài toán có thể brute-force với `21 × 10 = 210` phép thử:

```
Pos  0: d=1 → v3=0xe9db22, v4=0xdf7b  ✓
Pos  1: d=9 → v3=0xd95dad, v4=0xf4d1  ✓
Pos  2: d=3 → v3=0xb91dd8, v4=0xf14e  ✓
...
Pos 20: d=3 → v3=0x2443d5, v4=0x23b4  ✓

Hash cuối: 0xf178ad4b ✓ MATCH
```

**Passcode: `193947572935792398473`**

---

## 8. Script giải (Python)

Xem file `solve.py` đính kèm.

Chạy:
```bash
python solve.py intergalactic_keypad.exe
```

Output:
```
[*] Parsing PE file...
[*] Extracting data tables...
[*] Solving 21-digit passcode...
Pos  0: 1  (target3=0xe9db22, target4=0xdf7b)
Pos  1: 9  (target3=0xd95dad, target4=0xf4d1)
...
Pos 20: 3  (target3=0x2443d5, target4=0x23b4)

[*] Verifying final hash...
[+] Hash: 0xf178ad4b ✓

╔══════════════════════════════════════╗
║  PASSCODE: 193947572935792398473     ║
║  Use this to decrypt the .zip file  ║
╚══════════════════════════════════════╝
```

---

## 9. Timeline phân tích

| Bước | Việc làm |
|---|---|
| 1 | Mở Ghidra dump, xác định hàm entry và WinMain |
| 2 | Trace luồng từ button click → `FUN_1400140f0` |
| 3 | Nhận ra tất cả primitive ops là hàm void wrapper |
| 4 | Decode từng wrapper → bảng alias |
| 5 | Phát hiện `FUN_140013450/550` là noise (luôn true/false) |
| 6 | Extract 5 lookup tables + S-box từ binary |
| 7 | Implement Python solver, phát hiện thiếu XOR `(v3 >> 7) & 0xffff` |
| 8 | Brute-force 210 trường hợp, xác thực hash cuối |

---

## 10. Key Takeaways

- **Void wrapper obfuscation:** Kỹ thuật bọc primitive ops trong hàm `void` để Ghidra không hiển thị return type rõ ràng — cần đọc kỹ calling convention.
- **Arithmetic noise:** Hàm trông phức tạp nhưng kết quả luôn cố định (p*(p+1) luôn chẵn).
- **Anti-debug không block:** Chương trình vẫn chạy đúng khi có debugger, chỉ thêm nhiễu — tốt nhất là phân tích tĩnh offline.
- **XOR ẩn:** `v4 = v4_raw ^ ((v3 >> 7) & 0xffff)` dễ bỏ sót nếu đọc code không kỹ.
