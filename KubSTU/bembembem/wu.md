# 🚩 Write-up CTF: bembembem (Steganography)

**Đề bài:** Cho một file `bembembem.mp4` (268 MB) kèm lời dẫn nhắc đến các địa danh Murino, Molochnoe và một đặc tính "cat-ness".

## Bước 1: Thu thập thông tin (Reconnaissance)
Bắt đầu bằng việc kiểm tra metadata của file video bằng `exiftool`.
```bash
exiftool bembembem.mp4
```
**Phát hiện quan trọng:**
1.  **Warning:** `Truncated 'ofj8' data` -> Có dữ liệu lạ bị nối vào cuối file MP4.
2.  **Metadata tùy chỉnh:** Có một trường là `Vid Md 5` chứa chuỗi Hex 32 ký tự: `6899efc8f52bffb08c5ac45deee24f64`. Đây là một dấu hiệu cực kỳ khả nghi.

## Bước 2: Truy tìm hướng dẫn ẩn (The Matryoshka)
Bỏ qua các kết quả false-positive từ `binwalk`, chúng ta mở file bằng Hex Editor và tìm kiếm chuỗi `ofj8` dựa trên cảnh báo của ExifTool.
Ngay sát khu vực có chuỗi `ofj8`, phát hiện một khối dữ liệu base64. 

Sử dụng **CyberChef**, thiết lập công thức:
`From Base64` -> `Zlib Inflate`
Kết quả thu được là một file văn bản chứa "luật chơi" bằng tiếng Nga của tác giả[cite: 1]. 

Tóm tắt yêu cầu từ file hướng dẫn:
*   **Mật khẩu:** Nằm ở phút 42, tần số trên 10.000Hz của phổ âm thanh[cite: 1]. Phải dài đúng 8 ký tự[cite: 1].
*   **Dữ liệu ẩn:** Đuôi file MP4 chứa một file nén định dạng PK (ZIP)[cite: 1].
*   **Mã hóa:** File ZIP này đã bị XOR với khóa lặp[cite: 1]. Khóa chính là chuỗi `vid_md5` (32 ký tự) lấy được từ Bước 1[cite: 1].

## Bước 3: Phân tích phổ âm thanh (Spectrogram)
Tách file âm thanh từ video bằng `ffmpeg`:
```bash
ffmpeg -i bembembem.mp4 -vn -acodec pcm_s16le -ar 44100 audio.wav
```
Mở `audio.wav` bằng **Audacity**, chuyển sang chế độ xem **Spectrogram**. Cuộn đến mốc thời gian **42:00** và nhìn ở dải tần số **> 10.000 Hz**, chúng ta đọc được chữ: **`K0t05t`**.
Tuy nhiên, hướng dẫn yêu cầu mật khẩu phải dài đúng 8 ký tự[cite: 1]. Dựa vào câu dẫn đầu tiên trong file text: *"Bạn đã vớt được cái chai từ ông chủ của căn hộ số 67..."*[cite: 1], ta ghép thêm số nhà vào và có mật khẩu hoàn chỉnh: **`K0t05t67`**.

## Bước 4: Giải mã XOR & Trích xuất File ZIP
Chìa khóa XOR là `6899efc8f52bffb08c5ac45deee24f64`.
Magic bytes chuẩn của một file ZIP là `PK\x03\x04` (Hex: `50 4B 03 04`).
Nếu lấy 4 byte này đem XOR với 4 byte đầu của key (`36 38 39 39`):
`0x50 ^ 0x36 = 0x66 (f)`
`0x4B ^ 0x38 = 0x73 (s)`
`0x03 ^ 0x39 = 0x3A (:)`
`0x04 ^ 0x39 = 0x3D (=)`

=> File ZIP bị giấu sẽ bắt đầu bằng chuỗi **`fs:=`**. Dò trong Hex Dump, chuỗi này nằm ở nửa cuối file.
Sử dụng script Python để tự động hóa việc tìm vị trí, cắt file và giải mã XOR:

```python
file_path = 'bembembem.mp4'
key = b'6899efc8f52bffb08c5ac45deee24f64' 

with open(file_path, 'rb') as f:
    data = f.read()

start_idx = data.find(b'fs:=')
payload = data[start_idx:]

decrypted = bytearray()
for i in range(len(payload)):
    decrypted.append(payload[i] ^ key[i % len(key)])
    
with open('chest.zip', 'wb') as out:
    out.write(decrypted)
```

## Bước 5: Lấy cờ (Get Flag)
Kết quả của script là một file `chest.zip` hợp lệ. Giải nén file này bằng mật khẩu **`K0t05t67`**, thu được các file ảnh trái cây (nho, mận, táo, chuối)[cite: 1] và quan trọng nhất là file `flag.txt` chứa cờ cuối cùng của bài lab.

---
**Bài học rút ra:** 
* Không phải lúc nào `binwalk` cũng đưa ra kết quả đúng đối với các file media có entropy cao.
* Kỹ năng phân tích Hex/Magic Bytes kết hợp với phép toán XOR cơ bản có thể giúp định vị payload cực kỳ chuẩn xác mà không cần đoán mò.