# [Write-up] CSCG 2026 - Connivance (Reverse Engineering)

## 1. Thông tin Challenge
* **Tên bài:** Connivance
* **Thể loại:** Reverse Engineering / VM / Cryptography
* **Mô tả:** Bài toán mô phỏng lại một phần cơ chế DRM (Digital Rights Management) đằng sau Tinfoil - một ứng dụng homebrew trên Nintendo Switch. Đề bài cung cấp một file thực thi `main`, các file mã bytecode `.tfl` (`hello_world.tfl`, `flag_checker.tfl`) và thư mục `romfs` chứa hệ thống tệp ảo bị mã hóa.

## 2. Phân tích ban đầu (Initial Analysis)
Khi tiến hành dịch ngược file thực thi `main` (ELF 64-bit) bằng Ghidra/IDA, ta dễ dàng nhận ra chương trình đang thực thi một **Máy ảo (Virtual Machine - VM)** tùy chỉnh để đọc và chạy các file `.tfl`.

Cấu trúc cốt lõi của VM:
* **Độ dài lệnh cố định:** Mỗi instruction dài **16 bytes**.
* **Opcode & Operand:** 2 bytes đầu tiên là mã lệnh (Opcode) giới hạn từ `0x00` đến `0x5E`, 14 bytes còn lại là toán hạng (Operand).
* **Dispatch Table:** VM khởi tạo một mảng các con trỏ hàm để ánh xạ Opcode với các thao tác tương ứng (Bitwise NOT, Memory Load, Compare, Shift Right, v.v.).

## 3. Dịch ngược Bytecode (Writing the Disassembler)
Kiểm tra file `hello_world.tfl`, ta thấy file bắt đầu bằng 16 bytes header chứa chữ ký `TINFOIL`. Bằng cách cắt bỏ header này, ta có thể viết một script Python `disassemble.py` ánh xạ Opcode với bảng Dispatch Table để đọc luồng thực thi.

Kết quả disasm `hello_world.tfl` tiết lộ các hành động:
1. Load đường dẫn `romfs:/blob` và `romfs:/damocles.bin`.
2. Load một hằng số 64-bit `0x2143658721436587`.
3. Cắt 256 bytes đầu tiên của file `damocles.bin` và lưu vào thanh ghi.

Đây thực chất chỉ là đoạn bootloader. Quá trình phân tích động (strace) cho thấy VM tiếp tục nạp file `connivance.bin` lớn hơn nhiều để thực thi logic thật.

## 4. Vượt qua Anti-Debugging & Memory Carving
Chương trình có cơ chế Anti-Debugging bằng cách liên tục đọc `/proc/self/maps` để kiểm tra toàn vẹn mã bộ nhớ (checksum). Nếu dùng Software Breakpoint trong GDB, chương trình sẽ tự sát (exit code 1).

**Cách khắc phục:**
Sử dụng kỹ thuật bắt System Call (Syscall Catchpoint) trong GDB:
```bash
gdb --args ./main flag_checker.tfl
pwndbg> catch syscall read
pwndbg> condition 1 $rdi == 0
pwndbg> run
```
Khi chương trình dừng lại để chờ nhập Flag, toàn bộ bytecode đã được giải mã và nằm phơi bày trên Heap. Ta dùng lệnh `vmmap` tìm địa chỉ Heap, `dump binary memory` ra file tĩnh, và viết script trượt qua Heap (Memory Carving) để nhổ các khối lệnh hợp lệ ghép thành các file `.bin` hoàn chỉnh (`connivance.bin` và `flag_checker_decrypted.bin`).

## 5. Phân tích thuật toán mã hóa (The VM Logic)
Sau khi có được bytecode thuần của `flag_checker`, ta đưa qua script Disassembler và thu được kịch bản kiểm tra cờ. VM không so sánh chuỗi theo mảng byte tĩnh mà sử dụng kết hợp **SHA-256** và **Bit-shifting**:

1. Lấy input người dùng (giới hạn phần lõi 19 ký tự).
2. Thực hiện phép đảo bit (`Bitwise NOT`) trên toàn bộ chuỗi: `~c & 0xFF`.
3. Vòng lặp Hashing (chạy 8 lần):
   * Băm SHA-256 chuỗi hiện tại và lưu vào buffer tổng.
   * Dịch phải 1 bit (`>> 1`) cho từng byte trong chuỗi đầu vào.
4. Cuối cùng, so sánh buffer chứa 8 mã Hash này với dữ liệu trong `romfs:/dragonfly.bin`.

## 6. Lỗ hổng Bit-Slice & Exploit
Thuật toán có một điểm yếu chí mạng: Vì mảng byte liên tục bị dịch phải (`>> 1`), ở các vòng lặp cuối, các bit thấp sẽ bị đẩy ra ngoài. Mã hash SHA-256 ở bước thứ 8 chỉ còn phụ thuộc duy nhất vào **1 bit cao nhất (MSB)** của từng ký tự.

Thay vì phải brute-force toàn bộ không gian chuỗi, ta có thể đảo ngược quá trình bằng cách **vét cạn từng bit một** (từ bit 6 lùi về bit 0, do bit 7 luôn là 1 với mã ASCII in được). Tại mỗi tầng, ta chỉ cần thử $2^{19}$ (khoảng 524,000) trường hợp – một con số cực nhỏ với năng lực tính toán hiện nay.

Viết script Python trích xuất 8 mã Hash từ `dragonfly.bin`, tái tạo logic của VM và giải hệ bit:
```text
[+] Sanity check: Logical shift (Unsigned) - Chuẩn!
[*] Đang quét vét cạn tầng bit thứ 6...
[*] ...
[*] Đang quét vét cạn tầng bit thứ 0...
[+] FLAG TÌM ĐƯỢC: dach2026{lE3t_R3V3RSe_MAsTER}
```

**Flag:** `dach2026{lE3t_R3V3RSe_MAsTER}`