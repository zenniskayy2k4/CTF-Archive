# [Write-up] Forensic Challenge: Layers (TexSaw CTF)

## 1. Tổng quan thử thách
Thử thách cung cấp một bộ tệp nén lồng nhau, mỗi lớp đại diện cho một hệ điều hành và kỹ thuật Forensic khác nhau:
*   **Layer 1:** Apple (DMG) - Resource Forks/Metadata.
*   **Layer 2:** Windows (VHDX) - Alternate Data Streams (ADS).
*   **Layer 3:** Linux (Ext4) - Data Carving/Zlib Compression.

---

## 2. Layer 1: Apple Mac (DMG)
*   **Tệp tin:** `layer1.zip` chứa `layer1.dmg`.
*   **Phân tích:** Sử dụng `7z` để kiểm tra cấu trúc file `.dmg` ngay trên Linux/WSL.
*   **Thực hiện:**
    ```bash
    7z x layer1.dmg
    ```
*   **Kết quả:** Tìm thấy file `clue.txt` chứa thông tin:
    > `L2_PASSWORD=unz1p_m3`

---

## 3. Layer 2: Windows (VHDX & ADS)
*   **Tệp tin:** `layer2.zip` (Pass: `unz1p_m3`) chứa `evidence.vhdx`.
*   **Phân tích:** Đây là ổ đĩa ảo của Windows. Trong NTFS, dữ liệu có thể được giấu trong các Luồng dữ liệu phụ (**Alternate Data Streams - ADS**).
*   **Thực hiện:**
    Sử dụng lệnh `7z l -slt` để liệt kê chi tiết các stream ẩn:
    ```bash
    7z l -slt evidence.vhdx
    ```
    Phát hiện file `report.txt` có một stream phụ tên là `:secret.bin`. Tiến hành trích xuất:
    ```bash
    7z x evidence.vhdx -sns
    ```
*   **Giải mã:** File `secret.bin` chứa chuỗi Base64: `TDNfUEFTU1dPUkQ9bCFudXhfSTJfbjN4Nw==`.
    Giải mã ra được: `L3_PASSWORD=l!nux_I2_n3x7`.

---

## 4. Layer 3: Linux (Ext4 & Raw Data Decompression)
*   **Tệp tin:** `layer3.zip` (Pass: `l!nux_I2_n3x7`) chứa `ext4.img`.
*   **Phân tích:** 
    *   Gắn ổ đĩa (`mount`) thấy các file mồi nhử (`decoy_0`...`decoy_5`) đều trống rỗng.
    *   Dùng `strings` thấy dấu vết của `flag.txt` từng tồn tại nhưng đã bị xóa.
    *   Dấu hiệu quan trọng: Tìm thấy chuỗi ký tự lạ `+I(N,u()40vO1P44`. Trong kỹ thuật nén, chuỗi bắt đầu bằng mã Hex `2b 49` (`+I`) thường là dữ liệu được nén bằng thuật toán **Deflate (Zlib)** mà không có header (raw deflate).
*   **Thực hiện:**
    Sử dụng Python để tìm vị trí của chuỗi nén này trong file ảnh đĩa và giải nén nó:
    ```python
    python3 -c "import zlib; data = open('ext4.img', 'rb').read(); start = data.find(b'\x2b\x49'); print(zlib.decompress(data[start:], -15).decode())"
    ```

---

## 5. Kết quả (Flag)
Hệ thống giải nén thành công và trả về Flag:
**`texsaw{m@try02HkA_d0!12}`**

---

### **Các bài học Forensic rút ra:**
1.  **Apple DMG:** Có thể được giải nén như file lưu trữ thông thường bằng `7z`.
2.  **Windows ADS:** Luôn kiểm tra các stream ẩn trên hệ thống file NTFS bằng `7z -slt` hoặc `dir /r` trên Windows.
3.  **Linux Ext4:** Khi không tìm thấy file, hãy kiểm tra Journal, Orphan Files hoặc quét các chữ ký nén (magic bytes) như Zlib (`+I`) giấu trong vùng dữ liệu thô.