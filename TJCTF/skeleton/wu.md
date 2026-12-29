# 📝 WRITEUP: TJCTF - SKELETON (Forensics / Crypto)

### 1. Thông tin đề bài
- **Tên bài:** skeleton
- **Mô tả:** *"I zipped up a picture of the flag, but I forgot the password. Luckily, I saved the zip2john hash. Can you recover the image?"*
- **File đính kèm:** `hash.txt` (Chứa một đoạn mã băm định dạng `$pkzip2$`)

### 2. Phân tích ban đầu
Mở file `hash.txt`, ta thu được một chuỗi mã băm từ công cụ `zip2john`:
```text
flag.zip/flag.png:$pkzip2$1*1*2*0*12c*120*c8a6617a*0*26*0*12c*c8a6*81bd*36bee62...[hex string]...21c9*$/pkzip2$:flag.png:flag.zip::flag.zip
```
**Nhận xét:**
1. Đề bài không cho file `.zip` gốc, mà yêu cầu ta khôi phục lại ảnh chỉ từ chuỗi Hash.
2. Phân tích cấu trúc Hash của `$pkzip2$`:
   - Tên file bên trong là `flag.png`.
   - `120` (Hex) = 288 bytes (Kích thước ảnh thật).
   - `12c` (Hex) = 300 bytes (Kích thước sau khi mã hóa, bao gồm 12 byte Encryption Header).
   - Đoạn Hex siêu dài ở cuối có chính xác 600 ký tự (tương đương 300 bytes). Đây chính là **toàn bộ nội dung của bức ảnh đã bị mã hóa**!
3. Chạy `John the Ripper` và `Hashcat` để crack password (bao gồm cả dùng từ điển `rockyou` kết hợp rules và vét cạn Brute-force lên tới hàng chục tỷ trường hợp) đều thất bại. Mật khẩu là một chuỗi ngẫu nhiên dài không thể bẻ khóa.
4. **Hướng đi chuẩn (Intended way):** Tên bài là "skeleton" (Chìa khóa vạn năng). Kết hợp với việc ta đã có luồng dữ liệu mã hóa và biết định dạng file gốc là PNG, ta có thể dùng kỹ thuật **Known Plaintext Attack (KPA)** trên chuẩn PKZIP (Biham-Kocher Attack) để tìm ra 3 "Internal Keys" (Khóa nội bộ) mà không cần biết mật khẩu gốc là gì.

### 3. Các bước tiến hành (Exploitation)

#### Bước 1: Trích xuất dữ liệu mã hóa (Ciphertext)
Sử dụng một đoạn script Python nhỏ để chuyển đổi chuỗi Hex 600 ký tự ở cuối đoạn hash thành file nhị phân `cipher.bin` (300 bytes):

```python
import binascii

hex_data = "36bee62e49e2b2c41f6...[toàn bộ chuỗi hex]...c9"

with open("cipher.bin", "wb") as f:
    f.write(binascii.unhexlify(hex_data))
```

#### Bước 2: Chuẩn bị Known Plaintext (Văn bản rõ)
Bất kỳ file PNG hợp lệ nào cũng bắt buộc phải bắt đầu bằng 16 byte Header (Magic bytes + IHDR chunk) có giá trị Hex cố định là:
`89 50 4E 47 0D 0A 1A 0A 00 00 00 0D 49 48 44 52`

Ta sẽ dùng đoạn Header này làm chìa khóa đối chiếu để tấn công luồng dữ liệu.

#### Bước 3: Crack Internal Keys bằng công cụ `bkcrack`
Sử dụng công cụ `bkcrack` để đối chiếu đoạn mã hóa `cipher.bin` với đoạn Header PNG. 
Tham số `-x 0` chỉ định rằng đoạn Header này nằm ở **byte số 0** của bức ảnh gốc. `bkcrack` sẽ tự động xử lý và bù trừ 12 byte Encryption Header của chuẩn ZIP.

```cmd
bkcrack.exe -c cipher.bin -x 0 89504E470D0A1A0A0000000D49484452
```

Kết quả: Chỉ sau khoảng 10 phút tính toán, thuật toán đã bẻ gãy mã hóa ZIP và trả về 3 Khóa nội bộ (Internal Keys):
```text
Keys: c639d1ca b1fd3d6c 25bb9b08
```

#### Bước 4: Giải mã và thu hồi cờ
Sử dụng chính 3 keys vừa tìm được để yêu cầu `bkcrack` giải mã file `cipher.bin` và xuất thẳng ra file `flag.png`:

```cmd
bkcrack.exe -c cipher.bin -k c639d1ca b1fd3d6c 25bb9b08 -d flag.png
```

Mở file `flag.png` lên, ta nhận được hình ảnh chứa Flag:
**`tjctf{1ts_4ll_ab0ut_th3_keys}`**

---

### 💡 Bài học rút ra (Takeaways):
- Trong CTF, không phải lúc nào có hash cũng cắm đầu vào crack password bằng mọi giá. Tên bài và các gợi ý nhỏ giọt thường hướng ta đến những lỗ hổng thú vị hơn (ở đây là điểm yếu KPA của chuẩn nén PKZIP).
- Kỹ năng xử lý dữ liệu thô (Hex) và hiểu rõ cấu trúc (Header/Magic Bytes) của các định dạng file cơ bản (PNG, ZIP) là vũ khí cực kỳ quan trọng trong mảng Forensics.