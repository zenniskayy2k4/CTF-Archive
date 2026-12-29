Chúc mừng bạn đã chinh phục thành công bài CTF "Spongebob Squarepants"! Đây là một bài Steganography rất hay, kết hợp nhiều kỹ thuật từ sửa file, giấu tin lồng nhau (Nested Stegano) đến phân tích mật mã.

Dưới đây là bản **Write-up (WU)** chi tiết để bạn có thể lưu lại hoặc chia sẻ:

---

# [Write-up] Spongebob Squarepants - CryptoniteCTF

## 1. Thông tin thử thách
*   **Tên bài:** Spongebob Squarepants
*   **Thể loại:** Steganography
*   **File cung cấp:** `patrick.bmp` và `spongebob.jpeg`
*   **Mô tả:** File SpongeBob có vẻ bị hỏng, và Patrick có lẽ biết nhiều điều hơn chúng ta tưởng. Nhiệm vụ là tìm ra "Secret Formula" (Flag).

---

## 2. Các bước giải quyết

### Bước 1: Phân tích và Sửa lỗi file `spongebob.jpeg`
Khi sử dụng lệnh `file spongebob.jpeg`, hệ thống báo đây là `data` thay vì định dạng ảnh. Kiểm tra Header bằng Hex Editor, ta thấy 2 byte đầu là `00 00` (sai định dạng JPEG là `FF D8`) và định danh Exif bị sai (`88 89` thay vì `69 66`).

**Thực hiện:** Sử dụng Hex Editor hoặc Script Python sửa các byte đầu tiên:
*   `00 00` -> `FF D8`
*   `88 89` -> `69 66` (Chữ "if" trong "Exif")

**Kết quả:** File ảnh được khôi phục, hiện hình ảnh SpongeBob cùng dòng chữ màu đỏ: **`krabby-patties`**. Đây là manh mối mật khẩu thứ nhất.

### Bước 2: Tìm kiếm Passphrase trong `patrick.bmp`
Kiểm tra file `patrick.bmp` bằng lệnh `tail` hoặc `strings`, ta phát hiện một chuỗi văn bản lạ ở cuối file:
`mp3stego_with_plankton@2026`

Đồng thời, sự xuất hiện của từ khóa `mp3stego` gợi ý về công cụ cần dùng ở bước sau. Ta có manh mối mật khẩu thứ hai: **`plankton@2026`** (hoặc cả chuỗi tùy vào công cụ).

### Bước 3: Trích xuất file ẩn từ Patrick (Steghide)
Dựa trên gợi ý "Patrick luôn biết nhiều hơn những gì anh ta thể hiện", ta nghi ngờ Patrick đang giấu một file khác. Sử dụng công cụ `steghide` cùng mật khẩu tìm thấy trên ảnh SpongeBob (`krabby-patties`):

```bash
steghide extract -sf patrick.bmp -p krabby-patties
```

**Kết quả:** Trích xuất thành công file **`output.mp3`**. Khi nghe thử, file này phát ra những âm thanh nhiễu kỹ thuật số (cring cring), đặc trưng của dữ liệu bị giấu bằng MP3Stego.

### Bước 4: Giải mã Flag (MP3Stego)
Sử dụng công cụ **MP3Stego (Decode.exe)** để giải mã file âm thanh vừa tìm được. Thử nghiệm với các biến thể mật khẩu tìm được ở Bước 2.

**Lệnh thực hiện:**
```cmd
Decode.exe -X -P plankton@2026 output.mp3
```

**Kết quả:** Công cụ thông báo trích xuất dữ liệu thành công vào file **`output.mp3.txt`**. Mở file này ra, ta tìm thấy "Secret Formula" chính là Flag của bài toán.

---

## 3. Tổng kết logic bài giải
1.  **Sửa Header SpongeBob** -> Lấy mật khẩu `krabby-patties`.
2.  **Dùng mật khẩu lên Patrick** -> Trích xuất được file `output.mp3`.
3.  **Dùng mật khẩu ở cuối file Patrick** (`plankton@2026`) -> Giải mã MP3Stego để lấy Flag.

**Flag:** `cryptonite{...}` (Nội dung trong file `output.mp3.txt`)

---
*Chúc mừng bạn đã hoàn thành bài thi!*