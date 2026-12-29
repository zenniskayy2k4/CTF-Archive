## Write-up

Binary này implement một **stack-based virtual machine (VM)** nhỏ bên trong, giải thích cái tên "clockwork engine". Đây là cách reverse từng bước:

### 1. Nhận ra kiến trúc VM

Hàm `main` (0x401880) đọc input, sau đó dispatch vào một **jump table tại 0x485960** dựa trên opcode. Bytecode nằm tại `0x485a60`. VM có:
- `rdx` = Program Counter (PC)
- `rbx` = Stack Pointer (SP), stack là một byte array tại `rsp+0x50`
- `r8` = index counter, `r9` = error accumulator

### 2. Disassemble bytecode

Chương trình bytecode có 2 phase:

**Phase 1 (PC 0–31):** Đọc N byte random từ `/dev/urandom` và discard hết, chỉ là noise để làm khó static analysis.

**Phase 2 (PC 32–58):** Loop qua 44 ký tự input, với mỗi index `i`, tính:
```
rol8( (input[i] ^ sbox1[i & 7]) + i, 3 ) == sbox2[i]
```

### 3. Invert the check

Điều kiện cần thỏa mãn:
- Input phải đúng **44 ký tự**
- `sbox1 = [0xf6, 0xa5, 0x76, 0xd3, 0xc0, 0x17, 0xda, 0x3e]`
- `sbox2` = 44 byte expected values

Invert từng bước:
```python
input[i] = ( (ror8(sbox2[i], 3) - i) & 0xff ) ^ sbox1[i & 7]
```