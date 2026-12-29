# WRITEUP: LOCKED TEMPLE (REVERSE ENGINEERING)

## 1. Phân tích tổng quan (Static Analysis)
Thử thách cung cấp một file thực thi Linux sử dụng thư viện đồ họa **SDL2**. Qua mã giả từ Ghidra, ta xác định được các thành phần quan trọng:

*   **Bản đồ:** Một lưới ô vuông (grid) kích thước khoảng 10x8.
*   **Cơ chế:** Người chơi di chuyển bằng phím WASD. Khi dẫm lên các tấm áp suất (pressure plates), chương trình sẽ lưu lại chỉ số của tấm đó (0, 1, 2, 3).
*   **Mục tiêu:** Tìm chuỗi 8 phím đúng để mở cửa và tìm ra "Secret Digit" (con số bí mật) ẩn sau cánh cửa.

## 2. Phân tích luồng dữ liệu (Data Decryption)
Trước khi kiểm tra logic, chương trình thực hiện giải mã dữ liệu tại vùng nhớ `.data` thông qua hàm `FUN_00101bc0`.

Dựa vào Dump dữ liệu tại `DAT_00104020`: `71 22 90 11 63 74 81 52` (8 bytes).
Hàm `FUN_00101bc0` thực hiện vòng lặp XOR với biến tăng dần (bước nhảy là 5):
*   `Byte 0: 0x71 ^ 0 = 0x71`
*   `Byte 1: 0x22 ^ 5 = 0x27`
*   `Byte 2: 0x90 ^ 10 (0x0A) = 0x9A`
*   `Byte 3: 0x11 ^ 15 (0x0F) = 0x1E`
*   `Byte 4: 0x63 ^ 20 (0x14) = 0x77`
*   `Byte 5: 0x74 ^ 25 (0x19) = 0x6D`
*   `Byte 6: 0x81 ^ 30 (0x1E) = 0x9F`
*   `Byte 7: 0x52 ^ 35 (0x23) = 0x71`

**Mảng dữ liệu sau giải mã (Key Array):** `[0x71, 0x27, 0x9A, 0x1E, 0x77, 0x6D, 0x9F, 0x71]`

## 3. Tìm chuỗi Plate Order (Hàm `FUN_00101c40`)
Đây là hàm kiểm tra chuỗi phím. Khi dẫm đủ 8 tấm, chương trình chạy logic sau:

### Biến khởi tạo:
*   `bVar3 = Key[0] ^ 0x55 = 0x71 ^ 0x55 = 0x24`
*   `bVar6 = 11 (0x0B)`

### Thuật toán lặp:
Mỗi lần lặp `i` (từ 0 đến 7), phím đúng `P[i]` được xác định bởi công thức:
`P[i] = bVar3 & 3` (Lấy 2 bit thấp nhất).

Sau đó cập nhật `bVar3` cho lần lặp kế tiếp:
1.  `temp = (11 * (i+1)) ^ 0x55 ^ Key[i+1]`
2.  Nếu `P[i]` là số lẻ (1 hoặc 3): `bVar3 = temp >> 4` (dịch phải 4 bit).
3.  Nếu `P[i]` là số chẵn (0 hoặc 2): `bVar3 = temp`.

### Tính toán chi tiết từng ký tự:

1.  **Ký tự 1 (i=0):**
    *   `bVar3` hiện tại: `0x24`.
    *   `P[0] = 0x24 & 3 = 0`.
    *   Cập nhật: `temp = (11*1) ^ 0x55 ^ 0x27 = 0x79`. Vì `P[0]=0` (chẵn) nên `bVar3 = 0x79`.

2.  **Ký tự 2 (i=1):**
    *   `P[1] = 0x79 & 3 = 1`.
    *   Cập nhật: `temp = (11*2) ^ 0x55 ^ 0x9A = 0xD9`. Vì `P[1]=1` (lẻ) nên `bVar3 = 0xD9 >> 4 = 0x0D`.

3.  **Ký tự 3 (i=2):**
    *   `P[2] = 0x0D & 3 = 1`.
    *   Cập nhật: `temp = (11*3) ^ 0x55 ^ 0x1E = 0x6A`. Vì `P[2]=1` (lẻ) nên `bVar3 = 0x6A >> 4 = 0x06`.

4.  **Ký tự 4 (i=3):**
    *   `P[3] = 0x06 & 3 = 2`.
    *   Cập nhật: `temp = (11*4) ^ 0x55 ^ 0x77 = 0x0E`. Vì `P[3]=2` (chẵn) nên `bVar3 = 0x0E`.

5.  **Ký tự 5 (i=4):**
    *   `P[4] = 0x0E & 3 = 2`.
    *   Cập nhật: `temp = (11*5) ^ 0x55 ^ 0x6D = 0x0F`. Vì `P[4]=2` (chẵn) nên `bVar3 = 0x0F`.

6.  **Ký tự 6 (i=5):**
    *   `P[5] = 0x0F & 3 = 3`.
    *   Cập nhật: `temp = (11*6) ^ 0x55 ^ 0x9F = 0x88`. Vì `P[5]=3` (lẻ) nên `bVar3 = 0x88 >> 4 = 0x08`.

7.  **Ký tự 7 (i=6):**
    *   `P[6] = 0x08 & 3 = 0`.
    *   Cập nhật: `temp = (11*7) ^ 0x55 ^ 0x71 = 0x69`. Vì `P[6]=0` (chẵn) nên `bVar3 = 0x69`.

8.  **Ký tự 8 (i=7):**
    *   `P[7] = 0x69 & 3 = 1`.

**=> Plate Order: 01122301**

## 4. Tìm Secret Digit (Hàm `FUN_00101b40`)
Sau khi nhập đúng chuỗi phím, cửa mở và hàm `FUN_00101b40` được gọi để vẽ phần thưởng. Ta phân tích các lệnh vẽ đường thẳng (`SDL_RenderDrawLine`):

*   **Line 1:** `(0xd2, 0x8e)` đến `(0x10e, 0x8e)` $\rightarrow$ Toạ độ `(210, 142)` đến `(270, 142)`. Đây là một **vạch ngang** nằm ngang ở trên.
*   **Line 2:** `(0x10e, 0x8e)` đến `(0x10e, 0xac)` $\rightarrow$ Toạ độ `(270, 142)` đến `(270, 172)`. Một **vạch dọc** đi xuống từ phía bên phải.
*   **Line 3:** `(0x10e, 0xac)` đến `(0x10e, 0xca)` $\rightarrow$ Toạ độ `(270, 172)` đến `(270, 202)`. Tiếp tục kéo dài **vạch dọc** đó xuống dưới.

Kết hợp lại: Một thanh ngang trên đầu và một chân dọc dài bên phải tạo thành hình số **7**.

**=> Secret Digit: 7**

## 5. Kết luận Flag
Ghép các thành phần theo định dạng `upCTF{PlateOrder_SECRETDIGIT}`:

*   PlateOrder: `01122301`
*   Secret Digit: `7`

**Flag: `upCTF{01122301_7}`**