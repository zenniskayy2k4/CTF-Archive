# Write-up CTF: Small Blind (UTCTF)
**Thể loại:** Pwnable (Blind Format String)
**Mục tiêu:** Bắt đầu với 500 chip, nhân đôi tài sản (Double up) để lấy cờ. Không có mã nguồn hay file binary (Blind Pwn).

## 1. Dò dẫm trong bóng tối (Reconnaissance)
Bài toán đưa chúng ta vào một bàn Poker Texas Hold'em. Chúng ta có thể tương tác tại 3 điểm: Nhập tên, chọn chơi/thoát, và hành động cược (`raise/call/fold`).

Thử nghiệm các vector tấn công cơ bản vào phần **Enter your name**, chúng ta phát hiện ra lỗ hổng kinh điển: **Format String**.

```text
Enter your name: %p.%p.%p.%p.%p.%p.%p.%p
Welcome to the table, 0x7ffe26ca0c20.(nil).(nil).0x16.0x16.0x7ffe26ca3378.0x7ffe26ca337c.0x7ffe26ca3390!
```
Chương trình đã in ra các giá trị trên Stack do sử dụng hàm `printf(name)` trực tiếp mà không có chuỗi định dạng an toàn (như `printf("%s", name)`).

## 2. Rơi vào "Hố thỏ" (The Rabbit Hole)
Với gợi ý *"there's always more than one way to win"*, phản xạ đầu tiên của một Pwner là tìm kiếm lỗi logic liên quan đến tiền bạc (Integer Underflow/Overflow) ở chức năng `raise`.

Chúng ta đã dành rất nhiều thời gian phân tích cách chương trình báo lỗi:
*   `raise -16` $\rightarrow$ `Usage: raise <amount> (must be a multiple of 20)`
*   `raise 4294967356` $\rightarrow$ `You raise 60`

**Phát hiện thú vị:** Server bị lỗi **Integer Truncation**. Nó nhận số 64-bit, sau đó ép kiểu về `int` 32-bit để tính toán. Con số $4.294.967.356$ (tức $2^{32} + 60$) bị cắt ngọn và biến thành $60$. 
Tuy nhiên, tác giả bài thi đã dùng các bộ lọc rất kỹ để đảm bảo dù chúng ta có ép kiểu ra số âm thì các bước kiểm tra `% 20 == 0` hoặc logic trừ tiền vẫn không bị khai thác thành công (hoặc sẽ bị kẹt ở bước kiểm tra 64-bit).

Đây là một cái bẫy hoàn hảo để tiêu tốn thời gian!

## 3. "Mở mắt" và nhìn vào Stack (The Intended Path)
Quay trở lại với kết quả rò rỉ bộ nhớ (memory leak) ban đầu từ chuỗi `%p`:

> `0x7ffe... (nil) (nil) 0x16 0x16` **`0x7ffe26ca3378` `0x7ffe26ca337c`** `0x7ffe26ca3390`

Hãy chú ý đến vị trí thứ 6 (`%6$p`) và thứ 7 (`%7$p`).
*   `%6$p`: `0x7ffe26ca3378`
*   `%7$p`: `0x7ffe26ca337c`

**Tại sao chúng lại đặc biệt?**
1.  Chúng là các **Con trỏ (Pointers)** trỏ thẳng vào Stack (địa chỉ bắt đầu bằng `0x7ff...`).
2.  Chúng **cách nhau đúng 4 bytes** (`337c - 3378 = 4`).
3.  Trong C, `int` (kiểu số nguyên thường dùng để lưu điểm/tiền) có kích thước 4 bytes. Hai biến lưu số lượng Chip của Dealer và Player chắc chắn được khai báo cạnh nhau: `int dealer_chips = 500; int player_chips = 500;`.

Điều này có nghĩa là trên Stack của hàm `printf` đang có sẵn 2 con trỏ trỏ trực tiếp đến biến `dealer_chips` và `player_chips`! Trong Blind Pwn, có sẵn con trỏ trỏ đến mục tiêu mà không cần tự chèn địa chỉ là một "món quà từ trên trời rơi xuống".

## 4. Cú "All-In" bằng Format String (Exploitation)
Mục tiêu của chúng ta là "Double Up" (có số chip > 1000). Thay vì chơi bài, chúng ta sẽ **ghi đè trực tiếp** số chip của mình bằng lỗ hổng Format String.

**Vũ khí:** Lệnh **`%n`** trong hàm `printf`.
> *Khái niệm:* `%n` không in ra màn hình. Nó đếm số lượng ký tự ĐÃ ĐƯỢC IN RA màn hình trước đó, và ghi con số đó vào địa chỉ bộ nhớ mà con trỏ đang trỏ tới.

**Xây dựng Payload:**
Chúng ta cần ghi số `2000` vào biến `player_chips` (đang nằm ở vị trí con trỏ thứ 7).
1.  In ra 2000 ký tự: Dùng `%2000c` (in 1 ký tự nhưng đệm thêm 1999 khoảng trắng).
2.  Ghi vào vị trí thứ 7: Dùng `%7$n`.

**Payload hoàn chỉnh:**
`%2000c%7$n`

## 5. Thực thi và đoạt Cờ
Khi kết nối vào server và nhập tên:
```text
Enter your name: %2000c%7$n
Welcome to the table,                   ... [2000 khoảng trắng] ...                    !

Your chips: 2000  |  Dealer chips: 500
```

Phép màu đã xảy ra! Số chip của Player đã bị ghi đè thành 2000. Bây giờ, chỉ cần thoát game (`n` - exit) để kích hoạt hàm kiểm tra điều kiện thắng:

```text
Play a hand? (y to play / n to exit / t to toggle Unicode suits [currently on]): n
Thanks for playing, %2000c%7$n! Final chips: 2000

Incredible! You've minted new chips and won the prize: utflag{counting_chars_not_cards}
```

## 📝 Bài học rút ra (Takeaways)
1.  **Format String `%n` cực kỳ nguy hiểm:** Dù không có mã nguồn, việc tìm thấy các con trỏ "vô tình" trỏ vào biến quan trọng trên Stack có thể giúp Attacker thay đổi luồng game hoàn toàn.
2.  **Ý nghĩa của Flag:** `counting_chars_not_cards` (Đếm ký tự, không đếm bài) là một cách chơi chữ rất hay của tác giả. Trong Poker, "đếm bài" (counting cards) là kỹ năng của cao thủ; còn ở đây, hacker dùng `%n` để "đếm ký tự" in ra màn hình.
3.  **Blind Pwn cần sự nhạy bén:** Đừng bỏ qua những con số có vẻ ngẫu nhiên. Khoảng cách 4 bytes giữa 2 con trỏ chính là chìa khóa định đoạt ván bài.