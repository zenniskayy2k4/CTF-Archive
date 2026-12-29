# [Write-up] Broken Quest - TexSaw CTF

## 1. Phân tích sơ bộ (Static Analysis)
Sử dụng Ghidra để phân tích file binary `brokenquest`, ta thấy chương trình quản lý một mảng gồm 8 số nguyên (int). Người dùng có thể thực hiện 8 hành động để thay đổi giá trị của mảng này.

Mục tiêu là đưa mảng về các giá trị "đích" được định nghĩa trong hàm `main`:
- `local_38 = 2`
- `local_34 = 6`
- `local_30 = -4` (0xfffffffc)
- `local_2c = 6`
- `local_28 = 0`
- `local_24 = 4`
- `local_20 = -3` (0xfffffffd)
- `local_1c = 1`

**Mục tiêu cuối cùng:** Mảng `[2, 6, -4, 6, 0, 4, -3, 1]`.

## 2. Điểm yếu (The "Broken" Part)
Trong hàm `turn_in`, chương trình thực hiện kiểm tra:
```c
iVar1 = memcmp(param_1, param_2, 8);
if (iVar1 == 0) {
    puts("You turned in the quest!\n");
    handle_flag(param_1);
}
```
Hàm `memcmp` chỉ so sánh **8 byte đầu tiên**. Vì mỗi số nguyên `int` chiếm 4 byte, nên thực tế chương trình chỉ kiểm tra 2 số đầu tiên của mảng (`2` và `6`).

Tuy nhiên, hàm `handle_flag` lại sử dụng **toàn bộ 8 số nguyên** để thực hiện các phép toán giải mã flag. Nếu ta chỉ làm đúng 2 số đầu, flag in ra sẽ bị sai (rác).

## 3. Ý tưởng khai thác (Exploitation Idea)
Thay vì ngồi giải đố (logic puzzle) để tìm chuỗi phím bấm đưa mảng về đúng giá trị, ta sẽ sử dụng **GDB** để can thiệp trực tiếp vào bộ nhớ tại thời điểm hàm `turn_in` được gọi. Ta sẽ "ép" cả 8 giá trị trong mảng về đúng mục tiêu.

## 4. Các bước thực hiện (Step-by-step)

**Bước 1:** Mở chương trình bằng GDB (nên dùng bản Pwndbg để dễ quan sát):
```bash
gdb ./brokenquest
```

**Bước 2:** Đặt breakpoint tại hàm `turn_in`:
```gdb
pwndbg> b turn_in
```

**Bước 3:** Chạy chương trình, thực hiện một hành động bất kỳ (ví dụ bấm `1` để Reset), sau đó bấm `0` để chọn "Turn in Quest". Lúc này GDB sẽ dừng lại tại breakpoint.

**Bước 4:** Tại điểm dừng, thanh ghi `RDI` đang chứa địa chỉ của mảng hiện tại. Ta tiến hành ghi đè 8 giá trị mục tiêu vào địa chỉ này:
```gdb
set {int}$rdi = 2
set {int}($rdi+4) = 6
set {int}($rdi+8) = -4
set {int}($rdi+12) = 6
set {int}($rdi+16) = 0
set {int}($rdi+20) = 4
set {int}($rdi+24) = -3
set {int}($rdi+28) = 1
```

**Bước 5:** Tiếp tục thực thi chương trình:
```gdb
pwndbg> c
```

## 5. Kết quả
Chương trình thấy mảng đã khớp với bộ nhớ ta vừa sửa, thực hiện giải mã và in ra flag:
**Flag:** `texsaw{1t_ju5t_work5_m0r3_l1k3_!t_d0e5nt_w0rk}`

---
**Bài học rút ra:** Trong Reversing, đôi khi việc hiểu "Dữ liệu được dùng ở đâu" (Data Flow) quan trọng hơn việc giải quyết các thuật toán phức tạp mà tác giả dựng lên để đánh lạc hướng.