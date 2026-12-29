## Write-up: The_L0ng3st

**Category:** Misc / Crypto (Hash Identification)

### 1. Đề bài

**Chuỗi mã băm được cung cấp:**

```text
576a5debdec404ec476c1823fc8b45d909040f2da92195624b77c92fcc9c232a18f2f71ee81281fde3d8fe5763a3e7db576a5debdec404ec476c1823fc8b45d909040f2da92195624b77c92fcc9c232a18f2f71ee81281fde3d8fe5763a3e7db

```

* **Loại bài:** Nhận diện thuật toán (Hash identification).
* **Flag format:** `0xV01D{firsttype_secondetype.......}`
* **Ghi chú:** Không có dấu `-` trong flag.

### 2. Phân tích chuỗi

Đầu tiên, tiến hành đo chiều dài và quan sát cấu trúc của chuỗi đầu vào:

* Tổng độ dài chuỗi là **192 ký tự hex**.
* Khi quan sát kỹ, chuỗi lặp lại chính xác thành 2 nửa hoàn toàn giống nhau. Ta có thể chia chuỗi thành 2 block, mỗi block dài **96 ký tự**:

> **Block 1 (96 chars):** `576a5debdec404ec476c1823fc8b45d909040f2da92195624b77c92fcc9c232a18f2f71ee81281fde3d8fe5763a3e7db`
> **Block 2 (96 chars):** `576a5debdec404ec476c1823fc8b45d909040f2da92195624b77c92fcc9c232a18f2f71ee81281fde3d8fe5763a3e7db`

Ban đầu, một chuỗi 96 ký tự hex (tương đương 384 bits) thường dẫn đến giả định đây là thuật toán `SHA-384`. Tuy nhiên, định dạng này không chính xác, cho thấy tác giả đã sử dụng kỹ thuật ghép nối (concatenate) nhiều mã băm ngắn lại với nhau.

### 3. Giải quyết

Thay vì nhìn block 96 ký tự như một mã băm duy nhất, ta phân rã nó dựa trên độ dài tiêu chuẩn của các thuật toán phổ biến nhất trong CTF:

* **MD5:** Dài 32 ký tự hex (128 bits).
* **SHA-256:** Dài 64 ký tự hex (256 bits).

Nhận thấy tổng $64 + 32 = 96$, ta tiến hành cắt block 96 ký tự này ra làm hai phần:

1. **Phần 1 (64 ký tự đầu):**
`576a5debdec404ec476c1823fc8b45d909040f2da92195624b77c92fcc9c232a`
$\rightarrow$ Khớp hoàn hảo với độ dài của một mã băm **SHA-256**.
2. **Phần 2 (32 ký tự sau):**
`18f2f71ee81281fde3d8fe5763a3e7db`
$\rightarrow$ Khớp hoàn hảo với độ dài của một mã băm **MD5**.

Vì chuỗi gốc bao gồm 2 block 96 ký tự giống nhau ghép lại, nên cấu trúc tổng thể của chuỗi 192 ký tự sẽ là sự lặp lại của chuỗi thuật toán trên:
**SHA-256** + **MD5** + **SHA-256** + **MD5**

### Flag

Áp dụng quy tắc định dạng của đề bài (viết thường các thuật toán, phân cách bằng dấu gạch dưới `_`, không dùng dấu gạch ngang `-`), ta thu được kết quả cuối cùng.

**Flag:** `0xV01D{sha256_md5_sha256_md5}`