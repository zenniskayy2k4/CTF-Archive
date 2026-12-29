# [Write-up] Challenge: Zipped Up (Forensic/Crypto)

## 1. Mô tả bài toán (Challenge Description)
*   **Dữ liệu cung cấp:** File `zipped_up.zip`.
*   **Định dạng Flag:** `RS{...}`.

## 2. Phân tích (Initial Analysis)
Sử dụng các công cụ cơ bản để kiểm tra cấu trúc file ZIP:
*   `unzip -v zipped_up.zip` hoặc `7z l -slt zipped_up.zip`.

**Kết quả quan trọng:**
1.  **Thuật toán mã hóa:** `ZipCrypto` (Legacy). Đây là thuật toán cũ, có lỗ hổng bảo mật nghiêm trọng trước cuộc tấn công **Known Plaintext Attack (KPA)**.
2.  **Danh sách file:**
    *   `BeautifulDetailedSunset.png` (2,391,493 bytes) - Nén bằng **Deflate**.
    *   `flag.txt` (30 bytes) - Nén bằng **Stored** (Không nén).
3.  **Đặc điểm nhận dạng:** File ảnh có tên rất cụ thể và kích thước lớn, đây thường là dấu hiệu của việc sử dụng một file mẫu có sẵn trên mạng để làm "plaintext".

## 3. Ý tưởng giải quyết (Exploitation Idea)
Do file ZIP sử dụng `ZipCrypto`, nếu ta biết được ít nhất **12 byte** dữ liệu gốc (không mã hóa) của bất kỳ file nào bên trong, ta có thể tìm lại được bộ khóa (Internal Keys) để giải mã toàn bộ file ZIP mà không cần mật khẩu.

**Vấn đề:** Chúng ta không có file ảnh gốc `BeautifulDetailedSunset.png`.
**Giải pháp:** Tận dụng cấu trúc của file PNG. Mọi file PNG đều bắt đầu bằng một chuỗi byte cố định (Magic Bytes):
`89 50 4E 47 0D 0A 1A 0A 00 00 00 0D 49 48 44 52` (Header PNG và chunk IHDR).

**Rào cản kỹ thuật:** File ảnh được nén bằng `Deflate`. Trong chuẩn ZIP, một khối dữ liệu Deflate không nén (Stored block) thường bắt đầu bằng một header **5 byte**. Do đó, chuỗi Magic Bytes của PNG sẽ bắt đầu tại **Offset 5**.

## 4. Thực hiện (Execution)

### Bước 1: Tìm Keys bằng công cụ `bkcrack`
Sử dụng công cụ `bkcrack` để thực hiện tấn công KPA. Ta giả định file ảnh được lưu trữ với header 5 byte (thường thấy trong các bài CTF sử dụng lib nén tiêu chuẩn).

Lệnh thực thi:
```bash
bkcrack.exe -C zipped_up.zip -c BeautifulDetailedSunset.png -x 5 89504e470d0a1a0a0000000d49484452
```
*Giải thích:*
*   `-C`: File ZIP mục tiêu.
*   `-c`: File dùng để tấn công.
*   `-x 5 [Hex]`: Chỉ định chuỗi Magic Bytes của PNG bắt đầu tại offset 5.

**Kết quả:**
Tìm thấy bộ Keys: `171fd011 67f44485 3b7e96f9`.

### Bước 2: Trích xuất Flag
Sau khi có Keys, ta không cần mật khẩu. Sử dụng Keys để giải mã trực tiếp file `flag.txt`.

Lệnh thực thi:
```bash
bkcrack.exe -C zipped_up.zip -c flag.txt -k 171fd011 67f44485 3b7e96f9 -d flag_recovered.txt
```

### Bước 3: Đọc kết quả
Mở file `flag_recovered.txt` để lấy flag.
*   **Flag:** `RS{F41ling_4t_z1p_and_Crypt0}`

## 5. Kiến thức rút ra (Lessons Learned)
1.  **ZipCrypto là "tử huyệt":** Tuyệt đối không dùng ZipCrypto để bảo mật dữ liệu thực tế. Luôn ưu tiên AES-256.
2.  **Magic Bytes là vũ khí:** Trong Forensic, việc nhớ các Magic Bytes của các định dạng file phổ biến (PNG, JPG, PDF, ELF...) giúp thực hiện tấn công KPA rất nhanh.
3.  **Offset trong ZIP:** Khi tấn công file nén `Deflate`, hãy nhớ đến header 5-byte của khối dữ liệu. Nếu `-x 0` không ra, hãy thử `-x 1`, `-x 5`.
4.  **Stored Method:** Nếu trong ZIP có một file cực nhỏ được để ở chế độ `Stored` (như `flag.txt` ở bài này), đó là một mục tiêu tấn công thay thế nếu ta đoán được nội dung flag (ví dụ đoán `RS{...`).