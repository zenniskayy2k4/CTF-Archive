# Write-up: Marauder Matchup - RITSEC CTF

**Category:** Reverse Engineering
**Architecture:** Linux ELF 64-bit, ARM aarch64 (Statically linked, Stripped)

## 1. Giới thiệu đề bài
Đề bài cho chúng ta một file thực thi `arsenal` (chạy trên kiến trúc ARM64) và một gợi ý:
> *"There's an opposing ship that just snuck up on us! They seem to have gotten a head start one before us. Can you find their pid and kill it before they do us in?"*

Từ gợi ý này, mục tiêu của bài toán rất rõ ràng:
1. Đối thủ khởi động trước chúng ta 1 bước $\rightarrow$ **PID của địch = PID của ta - 1**.
2. Nhiệm vụ: Tìm PID của mình, suy ra PID của địch và tiêu diệt (kill) tiến trình đó.

## 2. Phân tích tĩnh (Static Analysis)
Do đây là file ARM64, ta đưa file vào **Ghidra** hoặc **IDA Pro** để decompile. Khi phân tích hàm `main` và các hàm xử lý input, ta nhận thấy chương trình mô phỏng một **Máy ảo (Custom VM / Bytecode Interpreter)** hoạt động dựa trên ngăn xếp (Stack-based VM).

Chương trình cho phép người dùng truyền vào một payload có cấu trúc cụ thể để VM thực thi. Vòng lặp chính của VM cho phép ta nạp và chạy mã nhiều lần liên tiếp cho đến khi ta chủ động đóng kết nối.

### Cấu trúc Payload của VM
Dữ liệu gửi vào chương trình sẽ được parser đọc theo thứ tự sau:
1. **4 bytes (Integer):** Biến `N` - Số lượng hằng số (constants) sẽ sử dụng.
2. **N * 8 bytes (Double):** Mảng chứa các hằng số. Mỗi hằng số là một số thực Float 64-bit (Double).
3. **Phần còn lại (Bytes):** Mã lệnh (Bytecode / Opcodes) của chương trình.

### Tập lệnh (Instruction Set)
Phân tích hàm thực thi bytecode (hàm chứa câu lệnh `switch-case` lớn), ta xác định được các Opcodes sau:
* `0x00 <index>` **(OP_CONSTANT):** Lấy hằng số tại vị trí `index` trong mảng Constants và đẩy (push) vào đỉnh Stack.
* `0x01` **(OP_RETURN):** Lấy (pop) giá trị trên đỉnh Stack, in giá trị đó ra màn hình và kết thúc việc thực thi đoạn bytecode hiện tại (quay lại vòng lặp chờ payload mới).
* `0x02 <sub_opcode>` **(OP_SVC - Supervisor Call):** Gọi các hàm hệ thống (Syscall) tùy chỉnh do chương trình định nghĩa:
  * `0x00 (getpid)`: Lấy PID hiện tại của tiến trình và push vào Stack.
  * `0x01 (kill)`: Pop giá trị trên đỉnh Stack (đóng vai trò là PID mục tiêu), ép kiểu về Integer và thực hiện lệnh `kill(pid, SIGKILL)` để tiêu diệt tiến trình.
  * `0x02 (print)`: Pop giá trị và in ra màn hình.

## 3. Lên chiến thuật khai thác (Exploitation Strategy)
Mục tiêu là lấy PID hiện tại, trừ đi 1, rồi gọi lệnh `kill`. Tuy nhiên, máy ảo này **không có bất kỳ tập lệnh tính toán toán học nào** (như cộng, trừ, nhân, chia). 

Do không thể thực hiện phép toán `Target_PID = My_PID - 1` trực tiếp bên trong VM, chúng ta phải tận dụng tính năng "chạy nhiều lần" của chương trình để chia quá trình khai thác làm 2 giai đoạn:

* **Giai đoạn 1 (Information Leak):** Viết bytecode để gọi syscall `getpid`, sau đó gọi `OP_RETURN` để VM in ra PID của chúng ta. Đoạn script Python bên ngoài sẽ đọc kết quả này và tự làm toán trừ 1.
* **Giai đoạn 2 (Execution):** Đóng gói cái `Target_PID` vừa tính được thành một hằng số (mảng constants của payload). Viết bytecode để đẩy hằng số này vào stack, sau đó gọi syscall `kill`. Cuối cùng, để thoát sạch mà không bị lỗi `Stack Underflow` (do `OP_RETURN` luôn lấy 1 phần tử ra khỏi stack để in), ta đẩy thêm một giá trị rác (ví dụ `0.0`) rồi mới gọi `OP_RETURN`.

## 4. Xây dựng Script Khai thác
Sử dụng thư viện `pwntools` của Python để tương tác:

```python
from pwn import *
import struct

# Kết nối tới server
r = remote('marauder.ctf.ritsec.club', 1112)

log.info("--- STAGE 1: LEAK PID ---")
# Khai báo payload 1: 0 constants
payload1 = struct.pack('<I', 0)
# Opcode: OP_SVC getpid (0x02 0x00)
payload1 += b'\x02\x00'
# Opcode: OP_RETURN (0x01)
payload1 += b'\x01'

r.send(payload1)

# Lọc output để lấy dòng in ra PID
r.recvuntil(b'OP_RETURN\n')
pid_str = r.recvline().strip()
log.success(f"Leaked PID string: {pid_str.decode()}")

my_pid = int(float(pid_str))
target_pid = my_pid - 1

log.info(f"Our PID: {my_pid}")
log.info(f"Target Enemy PID: {target_pid}")

log.info("--- STAGE 2: KILL TARGET ---")
# Khai báo payload 2: 2 constants (Target PID và 1 số 0.0 làm rác)
payload2 = struct.pack('<I', 2)
payload2 += struct.pack('<d', float(target_pid)) # constants[0]
payload2 += struct.pack('<d', 0.0)               # constants[1] (dummy)

# Opcode: OP_CONSTANT 0 (push target_pid vào stack)
payload2 += b'\x00\x00'
# Opcode: OP_SVC kill (pop target_pid ra khỏi stack và kill process đó)
payload2 += b'\x02\x01'
# Opcode: OP_CONSTANT 1 (push số 0.0 vào stack làm dummy)
payload2 += b'\x00\x01'
# Opcode: OP_RETURN (pop số dummy ra để in và kết thúc an toàn)
payload2 += b'\x01'

r.send(payload2)

# Nhận flag
r.interactive()
```

## 5. Kết quả
Chạy đoạn script trên, chương trình gửi lệnh tiêu diệt thành công "phi thuyền địch" và trả về flag:
**`RS{gr4pp1ing_m4r4ud3r5}`**

---
Một bài Custom VM Reverse khá thú vị vì yêu cầu người giải phải linh hoạt nhận ra rào cản (thiếu tập lệnh toán học) và biết cách lợi dụng tính năng luồng I/O của ứng dụng để phá giải! Bạn có thể format lại nội dung này để đưa vào báo cáo/blog nhé.