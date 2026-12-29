## [Write-up] Forensic - Lost my keys (TexSaw CTF)

### 1. Phân tích file ban đầu (Initial Analysis)
Bắt đầu với file ảnh gốc `Temoc_keyring.png`. Kích thước file rất lớn (**43 MB**) so với độ phân giải là một dấu hiệu nghi vấn.

* **Exiftool:** Kiểm tra Metadata thấy cảnh báo: `Warning: [minor] Trailer data after PNG IEND chunk`. Điều này xác nhận có dữ liệu được "đính kèm" vào sau file ảnh gốc.
* **Binwalk:** Chạy `binwalk Temoc_keyring.png` phát hiện một file **Zip archive** bắt đầu tại offset `0x25580B0`.

### 2. Trích xuất dữ liệu (Data Extraction)
Sử dụng lệnh `binwalk -e` hoặc `exiftool -TrailerData` để lấy file Zip ra. Bên trong file Zip chứa hai ảnh quan trọng:
1.  `Temoc_keyring(orig).png`: Ảnh gốc (1024x1024).
2.  `where_are_my_keys.png`: Ảnh đã bị can thiệp (1024x1024).

Mặc dù mắt thường thấy hai ảnh này giống hệt nhau, nhưng kiểm tra **MD5 Hash** cho thấy chúng hoàn toàn khác nhau. Đây là dấu hiệu kinh điển của kỹ thuật giấu tin bằng phép toán ảnh (Image Math).

### 3. Phép toán XOR và Tăng cường (Image XOR & Enhancement)
Sử dụng thư viện **Pillow (Python)** để tìm sự khác biệt giữa hai ảnh bằng phép toán `ImageChops.difference` (tương đương với XOR).

Kết quả ban đầu cho ra một file đen kịt (`result_xor.png`), chứng tỏ sự khác biệt giữa hai ảnh là cực kỳ nhỏ (thường chỉ chênh lệch 1 đơn vị màu ở các bit LSB). 

**Bước đột phá:** Cần "kích sáng" (Enhance) những điểm khác biệt này lên. Bằng cách duyệt qua từng pixel, nếu có bất kỳ sự khác biệt nào (`diff > 0`), chúng ta chuyển nó thành màu đỏ rực (`255`).

```python
enhanced_diff = diff.point(lambda i: 255 if i > 0 else 0)
```
Kết quả thu được là một hàng các vạch màu đỏ và đen nằm sát mép trên cùng của ảnh.

### 4. Giải mã Binary sang ASCII (Decoding)
Hàng vạch đỏ/đen ở trên cùng thực chất là một chuỗi **Mã nhị phân (Binary stream)**:
* **Pixel màu Đỏ:** Đại diện cho bit `1`.
* **Pixel màu Đen:** Đại diện cho bit `0`.

Cứ mỗi 8 pixel (8 bits) sẽ tạo thành 1 byte ký tự ASCII. Viết script Python để quét hàng pixel `y=0`, gom bit và chuyển đổi:

```python
# Đoạn code logic cốt lõi
binary_str = ""
for x in range(img.width):
    if pixels[x, 0][0] > 0: # Nếu kênh Red > 0
        binary_str += "1"
    else:
        binary_str += "0"

# Convert 8-bit to Char
flag = "".join(chr(int(binary_str[i:i+8], 2)) for i in range(0, len(binary_str), 8))
```

### 5. Kết quả (Result)
Chuỗi thu được chính là flag cuối cùng:
**Flag:** `texsaw{you_found_me_at_key}`

---

### Tổng kết kỹ thuật (Key Takeaways)
* Luôn chú ý đến **Trailer data** trong file ảnh.
* Khi có hai file "Original" và "Modified", hãy nghĩ ngay đến **XOR/Difference**.
* Flag không phải lúc nào cũng hiện ra dưới dạng chữ, nó có thể được mã hóa dưới dạng các **vạch màu (pixel patterns)** đại diện cho hệ nhị phân.