# Write-up: Hidden in Plainsight (Cryptonite CTF)

### 1. Thông tin thử thách
*   **Tên bài:** Hidden in Plainsight
*   **Mô tả:** Đội ngũ Tachyon tại IIT Tirupati tuyên bố poster quảng bá của họ là "bất khả xâm phạm". Flag VIP được giấu bên dưới "núi nhiễu kỹ thuật số".
*   **File cung cấp:** 
    *   `Tachyon2.jpeg` (Ảnh poster)
    *   `Tachyon2.txt` (File thông báo sự kiện)

---

### 2. Bước 1: Khai thác file Văn bản (Whitespace Steganography)
Dựa vào gợi ý *"Read between the lines"* và sự xuất hiện bất thường của các khoảng trắng (Space/Tab) trong file `Tachyon2.txt`, chúng ta sử dụng công cụ **stegsnow** (chuyên dụng để trích xuất dữ liệu ẩn trong khoảng trắng).

**Lệnh thực hiện:**
```bash
stegsnow Tachyon2.txt
```
**Kết quả:** Nhận được chuỗi mật khẩu: `foundit`

---

### 3. Bước 2: Khai thác file Ảnh (Steghide)
Gợi ý về *"mountain of digital noise"* ám chỉ việc dữ liệu được giấu trong các điểm ảnh (LSB). Với mật khẩu đã tìm được ở Bước 1, chúng ta sử dụng công cụ **steghide** để trích xuất dữ liệu từ file ảnh.

**Lệnh thực hiện:**
```bash
steghide extract -sf Tachyon2.jpeg
# Nhập passphrase: foundit
```
**Kết quả:** Trích xuất thành công file `secret.zip`.

---

### 4. Bước 3: Phân tích file Zip (Forensics)
Sau khi giải nén `secret.zip`, chúng ta thấy một "núi" các file rác có tên dạng `flag1`, `flag2`,... Đây là kỹ thuật làm nhiễu để đánh lạc hướng người chơi.

Qua kiểm tra (hoặc dùng script quét), file **`flag201`** chứa một chuỗi văn bản trông giống như flag nhưng đã bị mã hóa.

---

### 5. Bước 4: Giải mã Flag (ROT13)
Nội dung trong file `flag201` là `GNPULBA{u1qq3a_1a_cy41af1tug}`. Nhận thấy định dạng này tương ứng với `Tachyon{...}`, chúng ta xác định đây là mã hóa **ROT13** (xoay vòng 13 ký tự trong bảng chữ cái).

**Cách giải:**
*   Sử dụng lệnh Linux: `cat flag201 | tr 'A-Za-z' 'N-ZA-Mn-za-m'`
*   Hoặc sử dụng công cụ online như CyberChef (Recipe: ROT13).

**Kết quả cuối cùng:**
`TACHYON{h1dd3n_1n_pl41ns1ght}`

---

### 6. Tổng kết kỹ thuật sử dụng
1.  **SNOW Steganography:** Giấu tin trong khoảng trắng cuối dòng.
2.  **Steghide:** Giấu file trong dữ liệu ảnh JPG bằng mật khẩu.
3.  **Haystack Defense:** Giấu file thật giữa hàng trăm file giả.
4.  **ROT13:** Mã hóa thay thế đơn giản.