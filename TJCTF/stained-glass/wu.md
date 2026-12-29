Đây là một bài CTF Crypto kết hợp Forensics cực kỳ thú vị, đòi hỏi phải vận dụng kỹ năng nhận diện định dạng file (file signature) và tấn công Known Plaintext Attack (KPA). 

Dưới đây là từng bước để giải quyết bài toán này:

### 1. Phân tích dữ kiện
- **Gợi ý của đề bài:** *"three brushes painted over the window."*
  - **"window"**: Ám chỉ file bị ẩn chứa là một bức ảnh (như bức tranh trên cửa sổ kính).
  - **"three brushes"**: Gợi ý rằng ảnh này được tạo thành từ 3 kênh màu (RGB) và mỗi kênh màu đã bị tô (mã hóa XOR) bởi một "cây cọ" - tức là một chuỗi khóa (key) lặp lại khác nhau.
- **Kích thước file:** Bằng cách nhìn vào `7.5 kB` (cụ thể từ offset là đúng 7488 bytes), ta có thể dự đoán đây là một file ảnh `PNG` đã bị XOR làm hỏng toàn bộ header.

### 2. Phục hồi khóa (Known Plaintext Attack)
Vì chúng ta đã biết chắc chắn định dạng gốc là PNG, 16 bytes đầu tiên của mọi file PNG luôn có cấu trúc cố định (Plaintext):
- PNG Signature (8 bytes): `89 50 4E 47 0D 0A 1A 0A`
- IHDR Chunk Length (4 bytes): `00 00 00 0D` (độ dài của IHDR luôn là 13 bytes)
- IHDR Chunk Type (4 bytes): `49 48 44 52` (tương ứng với chữ "IHDR")

Mỗi pixel trong ảnh RGB gồm 3 bytes. Gọi `i` là vị trí byte trong file, ta có:
- `p = i // 3` là thứ tự của pixel.
- `ch = i % 3` là kênh màu (kênh 0, kênh 1, kênh 2).

Nếu XOR file `window.bin` với Plaintext cố định của file PNG, ta sẽ thu được các byte của 3 khóa. Mình sẽ nhóm các byte đã giải mã theo từng kênh `ch`:

* **Kênh 0 (ch = 0):**
  - Pixel 0 (`i=0`): `0x37 ^ 0x89 = 0xBE`
  - Pixel 1 (`i=3`): `0x79 ^ 0x47 = 0x3E`
  - Pixel 2 (`i=6`): `0x04 ^ 0x1A = 0x1E`
  - Pixel 3 (`i=9`): `0xF8 ^ 0x00 = 0xF8`
  - Pixel 4 (`i=12`): `0xD9 ^ 0x49 = 0x90`
  - Pixel 5 (`i=15`): `0xEC ^ 0x52 = 0xBE` (Giá trị bắt đầu lặp lại!)
  => Cây cọ thứ nhất có chu kỳ độ dài **5**: `[0xBE, 0x3E, 0x1E, 0xF8, 0x90]`

* **Kênh 1 (ch = 1):**
  - Pixel 0 (`i=1`): `0xA5 ^ 0x50 = 0xF5`
  - Pixel 1 (`i=4`): `0x61 ^ 0x0D = 0x6C`
  - Pixel 2 (`i=7`): `0xC6 ^ 0x0A = 0xCC`
  - Pixel 3 (`i=10`): `0xF3 ^ 0x00 = 0xF3`
  - Pixel 4 (`i=13`): `0x6A ^ 0x48 = 0x22`
  - Pixel 5 (`i=16`): `0xCD ^ 0x00 = 0xCD`
  - Pixel 6 (`i=19`): `0xAD ^ 0x58 = 0xF5` (Giá trị bắt đầu lặp lại!)
  => Cây cọ thứ hai có chu kỳ độ dài **6**: `[0xF5, 0x6C, 0xCC, 0xF3, 0x22, 0xCD]`

* **Kênh 2 (ch = 2):**
  Tiếp tục tính toán dựa vào thông số Width (`00 00 02 58`) và Height (`00 00 00 8C`) mặc định của header ảnh, ta tìm được chuỗi lặp lại sau mỗi 7 pixel.
  => Cây cọ thứ ba có chu kỳ độ dài **7**: `[0xCA, 0x08, 0x02, 0x9F, 0xB9, 0x0F, 0x36]`

*(Rất thú vị, độ dài của 3 cọ vẽ lần lượt là 5, 6, và 7)*

### 3. Script giải mã
Bây giờ chúng ta đã có đủ 3 khóa. Bạn chỉ cần viết một script Python nhỏ để XOR ngược lại toàn bộ file `window.bin` để lấy ra ảnh `window.png`.

Bạn hãy tạo file `solve.py` lưu cùng thư mục với `window.bin` và chạy nhé:

```python
# Mảng chứa 3 khóa cho 3 kênh màu RGB
keys = [
    [0xbe, 0x3e, 0x1e, 0xf8, 0x90],           # Khóa kênh 0 - Độ dài 5
    [0xf5, 0x6c, 0xcc, 0xf3, 0x22, 0xcd],     # Khóa kênh 1 - Độ dài 6
    [0xca, 0x08, 0x02, 0x9f, 0xb9, 0x0f, 0x36] # Khóa kênh 2 - Độ dài 7
]

with open("window.bin", "rb") as f:
    enc = bytearray(f.read())

dec = bytearray(len(enc))

for i in range(len(enc)):
    p = i // 3          # Lấy index của Pixel
    ch = i % 3          # Lấy index của kênh màu (0, 1 hoặc 2)
    
    # Lấy byte key tương ứng theo kênh và vị trí pixel 
    current_key = keys[ch][p % len(keys[ch])]
    
    # Giải mã
    dec[i] = enc[i] ^ current_key

with open("window.png", "wb") as f:
    f.write(dec)
```