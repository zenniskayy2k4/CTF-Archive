# [Write-up] BSidesSF 2026 CTF - Misc/Terminal: roar

## 1. Thông tin thử thách
*   **Tên bài:** roar
*   **Điểm:** 100
*   **Mô tả:** *"This kitty is a bit verbose"* (Chú mèo này hơi rườm rà/nhiều lời).
*   **Gợi ý:** Từ khóa **"verbose"**.

## 2. Phân tích ban đầu
Khi kết nối tới server và thực hiện lệnh `ls`, chúng ta thấy file `flag.txt`.
Tuy nhiên, khi thực hiện lệnh `cat flag.txt`, terminal chỉ hiển thị một hình ảnh con sư tử được vẽ bằng các ký tự Braille nghệ thuật (ASCII art) và hoàn toàn không thấy Flag đâu.

```bash
ctf@roar:~$ cat flag.txt
(Hiển thị hình con sư tử màu cam/đỏ)
```

**Nhận định:** 
Trong môi trường Terminal, các bài dạng này thường sử dụng **ANSI Escape Sequences** (Mã điều khiển). Đây là các chuỗi ký tự đặc biệt dùng để đổi màu chữ, di chuyển con trỏ hoặc xóa màn hình. 
Gợi ý **"verbose"** ám chỉ việc chúng ta cần xem nội dung file một cách "chi tiết" hơn, bao gồm cả các ký tự điều khiển ẩn mà Terminal thường thực thi thay vì hiển thị.

## 3. Quá trình giải bài

### Bước 1: Kiểm tra các ký tự ẩn
Sử dụng lệnh `cat -v` (với `-v` là hiển thị các ký tự không in được dưới dạng văn bản). Đây là cách để vô hiệu hóa việc thực thi các mã ANSI.

```bash
ctf@roar:~$ cat -v flag.txt
```

### Bước 2: Quan sát kết quả
Trong đống mã màu và ký tự Braille rắc rối, chúng ta phát hiện một dòng rất khả nghi nằm gần cuối file:

```text
^[[1;30mC^[[1;31mT^[[1;32mF^[[1;33m{^[[1;34mc^[[1;35ma^[[1;36mt^[[1;37m_^[[1;38md^[[1;39mo^[[1;30mt^[[1;32m_^[[1;33mt^[[1;34mt^[[1;35my^[[1;36m}^[[1A^[[1D
```

### Bước 3: Giải mã nội dung
Chuỗi trên bao gồm các mã màu ANSI (có định dạng `^[[...m`) xen kẽ với từng chữ cái của Flag. Nếu loại bỏ các mã màu, ta thu được:

`C` `T` `F` `{` `c` `a` `t` `_` `d` `o` `t` `_` `t` `t` `y` `}`

**Flag:** `CTF{cat_dot_tty}`

## 4. Giải thích kỹ thuật
Tại sao khi `cat` bình thường lại không thấy?
Ở cuối chuỗi Flag có các mã: `^[[1A` và `^[[1D`.
*   `^[[1A`: Di chuyển con trỏ lên trên 1 dòng.
*   `^[[1D`: Di chuyển con trỏ sang trái 1 vị trí.

**Cơ chế:** 
1. Server in chuỗi Flag ra màn hình.
2. Ngay sau đó, mã `^[[1A` đẩy con trỏ ngược lên dòng vừa in Flag.
3. Tiếp theo, mã vẽ hình con sư tử được in ra, thực hiện việc **ghi đè (overwrite)** hoàn toàn lên các ký tự của Flag.
4. Vì tốc độ xử lý của máy tính rất nhanh, mắt người chỉ thấy hình con sư tử cuối cùng, còn Flag đã bị che mất ngay khi vừa xuất hiện.

Lệnh `cat -v` đã giúp ta đọc file dưới dạng văn bản thô, ngăn không cho Terminal thực hiện lệnh "di chuyển con trỏ và ghi đè", từ đó lộ ra Flag.

---
**Flag:** `CTF{cat_dot_tty}`