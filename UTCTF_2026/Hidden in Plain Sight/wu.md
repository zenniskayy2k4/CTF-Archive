### 1. Phân tích dữ liệu từ URL
Bạn đã rất tinh ý khi kiểm tra URL. Chuỗi bạn thấy:
`%F3%A0%81%B5%F3%A0%81%B4%F3%A0%81%A6...`

Đây là định dạng **URL Encoded** của các ký tự UTF-8. Hãy lấy một nhóm 4 byte làm ví dụ: `%F3%A0%81%B5`

*   Trong UTF-8, các byte bắt đầu bằng `F3` là dấu hiệu của một ký tự chiếm 4 byte.
*   Khi giải mã (decode) chuỗi `%F3%A0%81%B5`, ta thu được ký tự Unicode: **`U+E0075`**.

### 2. Tại sao Notepad++ không ra?
Các ký tự từ `U+E0000` đến `U+E007F` thuộc khối **Language Tags** trong Unicode.
*   **Mục đích:** Chúng được thiết kế để đánh dấu ngôn ngữ cho văn bản mà không hiển thị ra màn hình.
*   **Đặc điểm:** Chúng là "invisible" (vô hình). Notepad++ sẽ coi chúng là các ký tự trắng hoặc ký tự rác nếu không có font hỗ trợ, nên bạn sẽ không thấy flag hiện ra dù có copy-paste.

### 3. Quy luật giải mã (The "Aha!" Moment)
Các ký tự này có một quy luật cực kỳ đơn giản:
**Giá trị ASCII = Mã Unicode - 0xE0000**

Hãy thử với vài ký tự đầu trong URL của bạn:
1.  `%F3%A0%81%B5` $\rightarrow$ `U+E0075`. Lấy `75` (hex) $\rightarrow$ ASCII là **'u'**.
2.  `%F3%A0%81%B4` $\rightarrow$ `U+E0074`. Lấy `74` (hex) $\rightarrow$ ASCII là **'t'**.
3.  `%F3%A0%81%A6` $\rightarrow$ `U+E0066`. Lấy `66` (hex) $\rightarrow$ ASCII là **'f'**.
4.  `%F3%A0%81%AC` $\rightarrow$ `U+E006C`. Lấy `6C` (hex) $\rightarrow$ ASCII là **'l'**.

Ghép lại bạn sẽ thấy nó bắt đầu hình thành: `utfl...`

### 4. Cách giải nhanh (Write-up chi tiết)

#### Cách 1: Dùng CyberChef (Dễ nhất)
1.  Truy cập [CyberChef](https://gchq.github.io/CyberChef/).
2.  Dán chuỗi URL encoded (hoặc chuỗi văn bản gốc có chứa khoảng trắng lạ) vào ô **Input**.
3.  Nếu là chuỗi URL, dùng recipe **"URL Decode"**.
4.  Sau đó dùng recipe **"To Hexdump"**.
5.  Bạn sẽ thấy các mã hex như `e0 07 5`, `e0 07 4`. Chỉ cần nhìn vào các số cuối cùng của mỗi cụm 4 byte, bạn sẽ đọc được flag.

#### Cách 2: Dùng Python (Chuyên nghiệp)
Nếu bạn có một file hoặc chuỗi dài, dùng script Python này để "lọc" sạch:

```python
import urllib.parse

encoded_str = "Hidden%20%F3%A0%81%B5%F3%A0%81%B4%F3%A0%81%A6%F3%A0%81%AC%F3%A0%81%A1%F3%A0%81%A7%F3%A0%81%BB%F3%A0%80%B1%F3%A0%81%AE%F3%A0%81%B6%F3%A0%80%B1%F3%A0%81%B3%F3%A0%80%B1%F3%A0%81%A2%F3%A0%81%AC%F3%A0%80%B3%F3%A0%81%9F%F3%A0%81%B5%F3%A0%81%AE%F3%A0%80%B1%F3%A0%81%A3%F3%A0%80%B0%F3%A0%81%A4%F3%A0%80%B3%F3%A0%81%BDin%20Plain%20Sight"

# 1. Giải mã URL thành chuỗi Unicode
decoded_str = urllib.parse.unquote(encoded_str)

flag = ""
for char in decoded_str:
    cp = ord(char)
    # Kiểm tra nếu ký tự nằm trong dải E0000 - E007F
    if 0xE0000 <= cp <= 0xE007F:
        # Lấy mã ASCII bằng cách trừ đi E0000
        flag += chr(cp - 0xE0000)

print(f"Flag: {flag}")
```

### Kết quả:
Khi chạy giải mã toàn bộ chuỗi:
`utflag{1nv1s1bl3_un1c0d3}`

**Kỹ thuật này gọi là:** *ASCII Smuggling* hoặc *Invisible Macro/Tag Steganography*. Nó thường dùng để qua mặt các hệ thống lọc văn bản hoặc ẩn mã độc trong các đoạn chat (như Discord/Telegram).