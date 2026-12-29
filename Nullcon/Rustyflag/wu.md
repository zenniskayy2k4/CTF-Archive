Mình đã static-triage và solve được flag. Không chạy trực tiếp EXE.

## Kết luận nhanh

**File:** `rusty-flag.exe`
**SHA-256:** `61cd90f9473abedf151dd0f87266ef2be2b8398b8cc4eb2b7567cec0f7ef4f93`
**Loại:** Windows PE64 console, x86-64.
**Ngôn ngữ:** gần như chắc chắn là **Rust**. Evidence có Rust runtime/source path như `library\std\src\rt.rs`, `library\alloc\...`, panic/runtime formatting, và PDB name dạng `rusty_flag.pdb`; Ghidra dump cũng có Rust runtime entry/formatting code. 

## Malware check

Static-only thì mình **không thấy dấu hiệu malware rõ ràng**:

* Không thấy network API/string rõ như socket, HTTP, URL, C2.
* Không thấy dấu hiệu persistence rõ như registry run key, service install, scheduled task.
* Không thấy process injection API rõ kiểu `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`.
* Import/API chủ yếu giống runtime Rust/Windows bình thường: heap allocation, stdio, thread/runtime, exception handler, mutex, dynamic loading.

Tuy vậy, kết luận đúng phải là: **có vẻ là CTF crackme/VM challenge, không giống malware theo static triage hiện tại**, nhưng không thể chứng minh tuyệt đối benign nếu chưa dynamic analysis trong sandbox/VM.

## Flag

```text
ENO{w31rd_VM5_ar3_3s5y_t0_s0lv3_w1th_s0m3_r0t4t10ns}
```

## Cách giải

Binary dùng custom VM. Ở data `0x14001f618` có opcode-name table như `NOP`, `JUMP_UP`, `SWITCH`, `PUSH`, `POP`, `XOR`, `READ`, `WRITE`, `ROTATE_LEFT`, `MOV_R1`, `MOV_R2`, v.v.  Bảng length/metadata opcode nằm ở `DAT_14001f7c0`. 

Logic chính:

1. User input được convert thành các codepoint/byte và copy vào VM stack từ `stack[2]`.
2. VM setup một S-box kiểu RC4/KSA-ish.
3. Sau đó chạy loop transform từng byte.
4. Cuối cùng so sánh `stack[2+i]` với target encrypted bytes. Nếu sai thì nhảy tới `deadbeef` / `Wrong flag :-(`; nếu đúng thì in `Correct flag :-)`.

Mình extract được target bytes cuối:

```text
75 05 f6 49 90 57 9f 53 02 9e ae 1f 96 43 9a ed
95 16 76 6d fb 86 e3 06 2f c4 77 cd bd b4 33 af
20 45 43 9d 16 46 30 2c 61 d4 15 b5 ec 4d 49 64
a7 cb 32 b7
```

Với input zero length 52, output baseline trước compare là:

```text
60 3c cb a4 4d 9b 5b 9a 93 e3 f7 2a 42 3e 1f 24
59 6b ba a0 2f 63 9e d7 ef b9 ba 0d 0c 6d ff d2
fd 81 92 3c 6b 8b f0 99 ad a9 dc 75 3d 9d 98 a0
67 72 ff 42
```

Transform thực tế theo byte là:

```python
target[i] = baseline[i] ^ rol8(input[i], 2)
```

Nên invert:

```python
input[i] = ror8(target[i] ^ baseline[i], 2)
```

Script recover ngắn:

```python
target = bytes.fromhex(
    "7505f64990579f53029eae1f96439aed9516766dfb86e3062fc4"
    "77cdbdb433af2045439d1646302c61d415b5ec4d4964a7cb32b7"
)

baseline = bytes.fromhex(
    "603ccba44d9b5b9a93e3f72a423e1f24596bbaa02f639ed7efb9ba0d0c6d"
    "ffd2fd81923c6b8bf099ada9dc753d9d98a06772ff42"
)

def ror8(x, n):
    return ((x >> n) | ((x & ((1 << n) - 1)) << (8 - n))) & 0xff

flag = bytes(ror8(t ^ b, 2) for t, b in zip(target, baseline))
print(flag.decode())
```

Output:

```text
ENO{w31rd_VM5_ar3_3s5y_t0_s0lv3_w1th_s0m3_r0t4t10ns}
```
