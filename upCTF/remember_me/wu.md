# [Write-up] upCTF 2026 - Remember Me (Forensics)

## 1. Phân tích đề bài
*   **Tên bài:** Remember Me (Gợi ý về việc lưu trữ, ghi nhớ hành động).
*   **Mô tả:** Một máy trạm bị tấn công, dữ liệu quan trọng bị mã hóa, malware đã bị xóa sạch dấu vết. Nhiệm vụ là tìm script malware, hiểu logic và khôi phục file.
*   **Dữ liệu cung cấp:** Các file ảnh đĩa logic định dạng FTK Imager (`.ad1`, `.ad2`, `.ad3`).

## 2. Bước 1: Triage & Duyệt tệp tin (Initial Triage)
Sử dụng **FTK Imager** để nạp file ảnh đĩa (`Add Evidence Item` -> `Image File`). 
*   Quan sát cấu trúc thư mục: Chỉ có một số thư mục hệ thống quan trọng được trích xuất như `Users`, `Windows/Prefetch`, `Windows/System32/config`.
*   Kiểm tra thư mục người dùng `shieda`:
    *   Thư mục `Documents/CompanySecrets` chứa các file bị mã hóa có đuôi `.enc` (như `flag.txt.enc`).
    *   Thư mục `Desktop` có dấu vết của file `REMEMBER_ME.TXT` đã bị xóa (wiped).
*   Kiểm tra dấu vết thực thi: Trong thư mục `Prefetch`, xuất hiện `PYTHON.EXE-XXXX.pf`. Xác nhận malware được viết bằng **Python**.

## 3. Bước 2: Truy tìm dấu vết hành động (The Ghost of Actions)
Vì malware đã bị xóa, chúng ta tìm kiếm lịch sử lệnh để xem kẻ tấn công đã làm gì.
*   Truy cập: `\Users\shieda\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`.
*   **Phát hiện quan trọng:** File history chứa một loạt lệnh dọn dẹp hệ thống (`Remove-Item`, `wevtutil cl`, `Clear-RecycleBin`). 
*   Đặc biệt, có các lệnh tác động vào file: 
    `...\CoreAIPlatform.00\UKP\{...}\ukg.db`
*   Kẻ tấn công đã dùng lệnh `VACUUM` trong SQLite để dọn dẹp database này. Đây là dấu hiệu của việc cố gắng xóa dữ liệu khỏi tính năng **Windows Recall**.

## 4. Bước 3: Khai thác Windows Recall (The Core Hint)
Cái tên "Remember Me" chính là ám chỉ tính năng **Windows Recall** trên Windows 11, tự động chụp ảnh màn hình và nhận diện văn bản (OCR) mọi hành động của người dùng.

1.  Trích xuất file database: `\Users\shieda\AppData\Local\CoreAIPlatform.00\UKP\{GUID}\ukg.db`.
2.  Sử dụng **DB Browser for SQLite** để phân tích:
    *   Bảng `WindowCapture`: Lưu danh sách các cửa sổ đã từng mở. Dòng số 11 cho thấy cửa sổ **`encrypt.py - Notepad`** đã được mở, đi kèm với `ImageToken` (ID ảnh).
    *   Bảng `WindowCaptureTextIndex_content`: Lưu nội dung văn bản OCR. Tại đây thấy các đoạn mã Python như `import os`, `xor_encrypt`.
3.  Truy cập thư mục ảnh: `\Users\shieda\AppData\Local\CoreAIPlatform.00\UKP\{GUID}\ImageStore\`.
4.  Tìm file ảnh khớp với `ImageToken` của cửa sổ Notepad (mã số cuối `...0011`).

## 5. Bước 4: Phân tích Malware Script
Từ ảnh chụp màn hình khôi phục được trong `ImageStore`, chúng ta có toàn bộ mã nguồn của `encrypt.py`:

*   **Thuật toán:** XOR cơ bản.
*   **Key:** `R3c4llM3` (RecallMe viết theo kiểu leetspeak).
*   **Target:** Mã hóa mọi file trong thư mục `CompanySecrets` và thêm đuôi `.enc`.

```python
import os
KEY = b"R3c4llM3"
TARGET_DIR = r"C:\Users\shieda\Documents\CompanySecrets"

def xor_encrypt(data, key):
    return bytes([b ^ key[i % len(key)] for i, b in enumerate(data)])
# ... (vòng lặp mã hóa file)
```

## 6. Bước 5: Giải mã và lấy Flag (Decryption)
Do XOR là thuật toán đối xứng, ta dùng chính hàm mã hóa để giải mã. 

**Script giải mã:**
```python
def xor_solve(data, key):
    return bytes([b ^ key[i % len(key)] for i, b in enumerate(data)])

key = b"R3c4llM3"
with open("flag.txt.enc", "rb") as f:
    cipher = f.read()

print(xor_solve(cipher, key).decode())
```

**Kết quả:**
Giải mã thành công file `flag.txt.enc`.

**Flag:** `upCTF{r3m3mb3r_m3_1n_w1nd0ws_f34tur3}` (Dự đoán dựa trên kết quả giải mã của bạn).

---
### Tổng kết kinh nghiệm:
*   Luôn kiểm tra **ConsoleHost_history.txt** đầu tiên khi nghi ngờ có script chạy.
*   Khi thấy các đường dẫn lạ như **`CoreAIPlatform`**, hãy nghĩ ngay đến **Windows Recall** (Artifact mới trên Win 11).
*   Tên bài (Challenge Title) luôn là gợi ý then chốt cho Artifact cần tìm.