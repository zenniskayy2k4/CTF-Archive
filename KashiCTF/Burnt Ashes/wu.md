### **Write-up: Burnt Ashes (Forensic)**

**1. Phân tích File Image:**
*   Sử dụng lệnh `file` xác định `kashi_ritual_ledger.img` là hệ điều hành Linux (Ext4 filesystem).
*   Dùng `fls -r` (Sleuth Kit) để liệt kê cấu trúc thư mục. Phát hiện các file quan trọng trong `home/pandit_ved/`:
    *   `Notes/restoration_log.txt`: Nhật ký ghi lại việc quét các file BMP.
    *   `Documents/ritual_words.txt`: Danh sách 16 từ khóa nghi vấn.
    *   `.archive_payloads/`: Chứa các file mã hóa `stage2_ledger.enc` và tệp tin văn bản.
    *   `Pictures/ward_scans/`: Chứa 4 file BMP giấu tin.

**2. Thu thập manh mối (OSINT nội bộ):**
*   **Chat Logs (Inode 36, 37):** Tiết lộ quy tắc đặt mật khẩu (Passphrase Doctrine). Mật khẩu vòng 1 là `trishul-lantern-braid`, mật khẩu vòng 2 là cụm 4 từ bắt đầu bằng `ghat-manjari-` và 2 từ cuối lấy từ danh sách từ khóa.
*   **Email (Inode 28, 29):** Xác nhận thông tin về các file BMP và các "decoy" (mồi nhử).
*   **Notes (Inode 31):** Khẳng định file quan trọng nhất nằm trong một bản quét (scan) không mở được bằng mật mã thông thường.

**3. Giải mã Steganography:**
*   Thử mật mã decoy `trishul-lantern-braid` với 4 file BMP bằng `steghide`. Kết quả: `scan1`, `scan2`, `scan4` là hàng giả. `scan3.bmp` (`scan_midnight_index.bmp`) là mục tiêu thật.
*   Sử dụng **Stegseek** để brute-force `scan3.bmp` với tổ hợp: `ghat-manjari-[từ_1]-[từ_2]` (lấy từ `ritual_words.txt`).
*   Tìm thấy mật mã đúng: **`ghat-manjari-copper-owl`**.

**4. Tìm Flag:**
*   Sau khi trích xuất dữ liệu từ `scan3.bmp`, ta có tệp tin mã hóa lớp 2.
*   Tuy nhiên, khi kiểm tra kỹ hệ thống file bằng `icat` (hoặc duyệt trực tiếp tệp tin đã phục hồi), ta thấy nội dung của **Inode 25** (`stage2_ledger.txt`) chứa bản giải mã hoặc bản lưu nháp của tệp tin quan trọng nhất.
*   Đọc nội dung Inode 25 để lấy Flag.

**Flag:** `kashiCTF{ledger_ashes_remember_every_ritual}`

---
*Kinh nghiệm rút ra: Luôn kiểm tra tất cả các Inode văn bản trong thư mục ẩn, đôi khi "kẻ phản diện" để lại dấu vết chưa kịp xóa sạch!*