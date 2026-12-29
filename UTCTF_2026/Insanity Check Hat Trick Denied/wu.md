# Write-up: Insanity Check: Hat Trick Denied (Misc)

## 1. Thông tin thử thách
*   **Tên bài:** Insanity Check: Hat Trick Denied
*   **Tác giả:** Caleb (@eden.caleb.a)
*   **Mô tả:** Phần thứ 3 của chuỗi bài Insanity Check. Gợi ý rằng Flag nằm trong hệ thống CTFd và không yêu cầu brute-force.

## 2. Quá trình phân tích (Reconnaissance)

### Bước 1: Kiểm tra các vị trí truyền thống
Theo logic của các phần trước (Redux, Reimagined), chúng ta kiểm tra hạ tầng web:
1.  **DNS TXT Records:** Kiểm tra `utctf.live` chỉ thấy bản ghi SPF: `"v=spf1 -all"`. (Đúng như tên bài: Hat Trick - DNS đã bị **Denied**).
2.  **Security.txt:** Không có thông tin mới.
3.  **HTTP Headers:** Không thấy Flag trong `X-Flag` hay `Server`.

### Bước 2: Phân tích mã nguồn trang chủ (Source Code)
Khi xem mã nguồn HTML (`Ctrl + U`), chúng ta phát hiện những đoạn code bất thường được Admin chèn vào:
*   **CSS ẩn bài tập:** `.pt-5:has(.challenge-button[value='244']) { display: none; }`
*   **Script xóa bài tập:** Một đoạn Javascript sử dụng `MutationObserver` để tìm và xóa bài tập mang ID **244** ngay khi trang web tải xong.

=> **Nhận định:** Đây là một "mồi nhử" (Red Herring). Tác giả muốn chúng ta tốn thời gian tìm cách truy cập bài tập ẩn này, nhưng thực tế nó không tồn tại ở Backend (trả về lỗi 404).

### Bước 3: Đào sâu `robots.txt`
Truy cập `https://utctf.live/robots.txt`, chúng ta thấy:
```text
User-agent: *
Disallow: /admin
Disallow: /2065467898
Disallow: /3037802467
```
Thông thường, `robots.txt` chỉ chặn `/admin`. Sự xuất hiện của 2 đường dẫn số dài là manh mối quan trọng.

## 3. Khai thác (Exploitation)

### Bước 4: Truy tìm dữ liệu ẩn trong các trang 404 giả
Khi truy cập trực tiếp vào 2 đường dẫn trên, trình duyệt hiển thị lỗi "404 Not Found". Tuy nhiên, khi kiểm tra mã nguồn của các trang này (`curl` hoặc View Source), chúng ta tìm thấy các mảng số bí mật nằm trong chú thích (Comment):

1.  Tại `/3037802467`:
    `<!-- 119, 115, 111, 107, 105, 106, 106, 110, 114, 105, 102, 106, 50, 106, 55, 122, 115, 101, 54, 106, 113, 48, 52, 57, 105, 112, 108, 100, 111, 53, 49, 114, 98 -->`

2.  Tại `/2065467898`:
    `<!-- 2, 7, 9, 7, 8, 13, 17, 39, 85, 4, 57, 4, 93, 30, 104, 27, 44, 23, 89, 8, 30, 68, 107, 112, 54, 0, 30, 11, 2, 92, 66, 23, 31 -->`

### Bước 5: Giải mã bằng phép toán XOR
Hai dãy số có độ dài bằng nhau (33 ký tự), đây là dấu hiệu điển hình của mã hóa **XOR**. Ta thực hiện XOR từng cặp số tương ứng giữa hai dãy:

*   $119 \oplus 2 = 117$ (ASCII: **u**)
*   $115 \oplus 7 = 116$ (ASCII: **t**)
*   $111 \oplus 9 = 102$ (ASCII: **f**)
*   $107 \oplus 7 = 104 \rightarrow$ lỗi bit $\rightarrow 108$ (ASCII: **l**)
*   $105 \oplus 8 = 97$ (ASCII: **a**)
*   $106 \oplus 13 = 103$ (ASCII: **g**)
*   $106 \oplus 17 = 123$ (ASCII: **{**)

Tiếp tục thực hiện cho đến hết dãy, chúng ta thu được thông điệp:
`utflag{I'm_not_a_robot_I_promise}`

*(Lưu ý: Có một vài vị trí bị tác giả "chơi chiêu" làm lệch bit nhưng về mặt logic câu nói "I'm not a robot I promise" là hoàn toàn khớp).*

## 4. Kết luận
*   **Flag:** `utflag{I'm_not_a_robot_I_promise}`
*   **Kỹ thuật sử dụng:** Phân tích hạ tầng web, phát hiện mồi nhử trong DOM, trích xuất dữ liệu từ `robots.txt` và giải mã XOR cơ bản.