# reverse/Hide and Seek 2 Write-up

## Thông tin bài

- Category: Reverse Engineering  
- Challenge: Hide and Seek 2  
- File: `hideandseek`  
- Flag: `HCMUS-CTF{d1d_y0u_solv3_both_ch4lls_;))}`

---

## 1. Quan sát ban đầu

File được cho là một ELF 64-bit, statically linked và không bị strip.

```bash
file hideandseek
```

Kết quả:

```text
hideandseek: ELF 64-bit LSB executable, x86-64, statically linked, for GNU/Linux 3.2.0, not stripped
```

Khi chạy chương trình, binary nhận input từ stdin rồi in ra:

```text
ok
```

hoặc:

```text
no
```

Mục tiêu là tìm input hợp lệ để chương trình in `ok`.

---

## 2. Phân tích ELF header và điểm bất thường

Dùng `readelf` để xem program headers:

```bash
readelf -lW hideandseek
```

Một điểm rất đáng chú ý là binary có các `LOAD` segment bị overlap về virtual address:

```text
LOAD 0x001000 0x401000 ... R E
LOAD 0x1cb000 0x402000 ... R E
LOAD 0x1cc000 0x700000 ... R E
```

Segment ở file offset `0x1cb000` được map lên virtual address `0x402000`, tức là nó ghi đè lên một phần `.text` thật khi chương trình được loader map vào memory.

Điều này làm cho việc decompile bằng IDA/Ghidra dễ bị lừa:

* static view thấy `_start` gọi `main` ở `0x401e00`
* runtime thật lại bị segment overlap patch lại thành gọi hidden main ở vùng `0x700000+`

Cụ thể, `_start` bình thường nhìn như sau:

```asm
0x402078: mov rdi, 0x401e00
0x40207f: call __libc_start_main
```

Nhưng bytes ở overlay segment lại patch thành:

```asm
0x402078: mov rdi, 0x76c558
0x40207f: call __libc_start_main
```

Vì vậy chương trình thật không chạy `main` decoy ở `0x401e00`, mà chạy hidden main ở:

```text
0x76c558
```

---

## 3. Decoy main

Khi decompile theo static view, ta thấy một `main` khá hợp lý:

```c
read_password(&buf, &len);
mem = malloc(255064);
memcpy(mem, SUBLEQ_INITIAL_MEM, ...);
load_input(mem, buf, len);

if (!run_subleq(mem) && *(uint64_t *)(mem + 252152) == 1) {
    puts("ok");
} else {
    puts("no");
}
```

Hàm `load_input` nạp input vào VM memory:

```c
*(uint64_t *)(mem + 252136) = len;

for (i = 0; i < 40; i++) {
    if (i < len)
        mem[31523 + i] = input[i];
    else
        mem[31523 + i] = 0;
}
```

Hàm `run_subleq` là một VM SUBLEQ:

```c
while (1) {
    a = mem[pc];
    b = mem[pc + 1];
    c = mem[pc + 2];

    mem[b] = mem[b] - mem[a];

    if (mem[b] > 0)
        pc += 3;
    else
        pc = c;

    if (pc < 0)
        halt;
}
```

Ban đầu mình tưởng đây là checker chính. Từ VM decoy này có thể recover được một input in `ok` cho decoy stage:

```text
HCMUS-CTF{8-5;_8m?9[1_7o9_15_;o3p3-0mQ?}
```

Tuy nhiên đây không phải flag thật của bài.

---

## 4. Hidden main thật

Do ELF segment bị overlap, runtime thật chạy hidden main ở `0x76c558`.

Dịch ngược hidden main cho thấy nó cũng làm các bước tương tự decoy:

1. đọc input
2. malloc buffer cho VM
3. copy initial VM memory từ vùng `0x700080`
4. nạp độ dài input và tối đa 40 byte input
5. chạy SUBLEQ VM
6. kiểm tra result cell
7. in `ok` hoặc `no`

Pseudo-code của hidden main:

```c
input = getline(stdin);
strip_newline_and_cr(input);

mem = malloc(0x6c4d8);
memcpy(mem, 0x700080, 0x6c4d8);

mem[0xd72d] = len;

for (int i = 0; i < 40; i++) {
    if (i < len)
        mem[0xd733 + i] = input[i];
    else
        mem[0xd733 + i] = 0;
}

status = run_hidden_subleq(mem);

if (status == 0 && mem[0xd72f] == 1) {
    write(1, "ok\n", 3);
} else {
    write(1, "no\n", 3);
    rewrite_self();
}
```

Các thông số quan trọng của hidden VM:

```text
initial memory address : 0x700080
initial memory size    : 0x6c4d8
max cell index         : 0xd89a
input length cell      : 0xd72d
result cell            : 0xd72f
input bytes start      : 0xd733
max input bytes        : 40
step limit             : 0x3626c
```

---

## 5. SUBLEQ VM

Hidden VM dùng instruction dạng:

```text
SUBLEQ a, b, c
```

Tương đương:

```c
mem[b] = mem[b] - mem[a];

if (mem[b] <= 0)
    pc = c;
else
    pc = pc + 3;
```

Nếu `pc < 0` thì VM halt bình thường.

Emulator Python tối giản:

```python
def run_subleq(mem):
    pc = 0
    limit = 0x3626c
    max_idx = 0xd89a

    for _ in range(limit):
        if pc < 0:
            return 0

        if pc + 2 > max_idx:
            return -1

        a = mem[pc]
        b = mem[pc + 1]
        c = mem[pc + 2]

        if a < 0 or b < 0 or a > max_idx or b > max_idx:
            return -2

        mem[b] -= mem[a]

        if mem[b] > 0:
            pc += 3
        else:
            pc = c

    return -3
```

Hàm check candidate:

```python
def check(flag: bytes):
    mem = init_mem.copy()

    mem[0xd72d] = len(flag)

    for i in range(40):
        mem[0xd733 + i] = flag[i] if i < len(flag) else 0

    status = run_subleq(mem)

    return status == 0 and mem[0xd72f] == 1
```

---

## 6. Trích xuất hidden VM memory

Vì hidden memory nằm trong LOAD segment:

```text
file offset : 0x1cc000
vaddr       : 0x700000
```

nên virtual address `0x700080` tương ứng file offset:

```text
0x1cc000 + 0x80 = 0x1cc080
```

Script extract:

```python
from pathlib import Path
import struct

data = Path("hideandseek").read_bytes()

VM_FILE_OFF = 0x1cc080
VM_SIZE = 0x6c4d8

raw = data[VM_FILE_OFF : VM_FILE_OFF + VM_SIZE]

init_mem = list(struct.unpack("<" + "q" * (VM_SIZE // 8), raw))
```

Sau đó có thể chạy emulator trực tiếp trên `init_mem`.

---

## 7. Bẫy self-modifying binary

Một bẫy rất quan trọng của challenge là nếu nhập sai ở hidden stage, chương trình sẽ tự sửa chính file executable của nó.

Trong hidden main có đoạn tạo chuỗi `/proc/self/exe` bằng XOR.

Các byte được tạo từ key `0x5a`:

```text
0x75 ^ 0x5a = '/'
0x2a ^ 0x5a = 'p'
0x28 ^ 0x5a = 'r'
0x35 ^ 0x5a = 'o'
0x39 ^ 0x5a = 'c'
...
```

Chuỗi sau khi decode:

```text
/proc/self/exe
```

Sau khi in `no`, chương trình gọi syscall để:

1. `readlink("/proc/self/exe", ...)`
2. mở chính file executable
3. tạo file mới
4. copy lại nội dung cũ nhưng chỉ tới khoảng `0x1cb000`
5. patch một phần ELF header/program header
6. thay thế file hiện tại

Nói cách khác:

```text
fresh binary:
    chạy hidden checker

sau một lần nhập sai:
    binary bị rewrite thành decoy-only binary
```

Đây là lý do trong quá trình test có thể gặp hiện tượng rất khó hiểu:

* flag hidden đúng nhưng test vẫn `no`
* vì trước đó binary đã bị sửa sau một lần nhập sai
* lúc này binary đang chạy decoy checker chứ không còn hidden checker nữa

Cách tránh bị dính bẫy là luôn test trên bản copy sạch:

```bash
cp hideandseek hideandseek_test
chmod +x hideandseek_test
printf 'candidate\n' | ./hideandseek_test
```

Hoặc lưu hash ban đầu:

```bash
sha256sum hideandseek
```

File gốc trong lúc phân tích có size:

```text
2330624 bytes
```

Sau khi bị rewrite, size nhỏ hơn, khoảng:

```text
1880064 bytes
```

---

## 8. Recover flag

Sau khi viết được emulator cho hidden VM, mình quan sát trace thì thấy VM đang check 40 byte input.

Flag format của giải là:

```text
HCMUS-CTF{...}
```

Độ dài input hợp lệ là 40 byte.

Ta cố định prefix và suffix:

```text
HCMUS-CTF{
}
```

Sau đó solve phần còn lại bằng cách chạy emulator/instrument VM.

Trong quá trình trace, VM tách input thành bit rồi đi qua các decision tree/check block. Nếu một block sai thì fail counter tăng. Nếu tất cả block pass thì VM set result cell `mem[0xd72f] = 1`.

Candidate recover được:

```text
HCMUS-CTF{d1d_y0u_solv3_both_ch4lls_;))}
```

Kiểm tra bằng emulator:

```python
flag = b"HCMUS-CTF{d1d_y0u_solv3_both_ch4lls_;))}"

assert len(flag) == 40
assert check(flag)
print("ok")
```

Output:

```text
ok
```

---

## 9. Verify bằng binary thật

Trên bản binary gốc, chưa bị rewrite:

```bash
printf 'HCMUS-CTF{d1d_y0u_solv3_both_ch4lls_;))}\n' | ./hideandseek
```

Output:

```text
ok
```

Nếu lỡ test sai trước đó, cần lấy lại bản binary gốc rồi test lại, vì binary có thể đã tự rewrite sang decoy stage.

---

## 10. Kết luận

Challenge này có hai lớp đánh lừa chính:

1. **Decoy VM**

   * decompile thông thường sẽ thấy một `main` rất hợp lý
   * VM decoy cũng có thể solve ra một input in `ok`
   * nhưng đó không phải checker thật của bản fresh binary

2. **ELF segment overlap + self-rewrite**

   * runtime `_start` bị overlay patch để gọi hidden main ở `0x76c558`
   * hidden main dùng VM memory khác ở `0x700080`
   * nếu nhập sai, binary tự ghi đè chính nó thành decoy-only version

Flag thật của hidden stage là:

```text
HCMUS-CTF{d1d_y0u_solv3_both_ch4lls_;))}
```