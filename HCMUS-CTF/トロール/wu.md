# 🚩 Write-up: トロール (Troll) - HCMUS-CTF 
**Thể loại:** Misc / Web / Steganography
**Độ khó:** Medium - Hard (Chủ yếu là do Rabbit Holes)

## 📝 1. Tổng quan & Khảo sát ban đầu
Khi truy cập vào link đề bài cung cấp `https://troll.blackpinker.com/`, đập vào mắt người chơi là một trang web giao diện tối với dòng chữ *"You have been rick rolled by Mr. Ashley LMAO"* và một video Rickroll quen thuộc tự động phát.

Kiểm tra Source Code HTML, mọi thứ cực kỳ sạch sẽ. Hệ thống được bảo vệ bởi Cloudflare (thông qua các đoạn script cf-beacon).

**Những "Cú lừa" (Rabbit Holes) đã đi qua:**
Theo phản xạ tự nhiên của dân chơi CTF, chúng ta thường sẽ đâm đầu vào các hướng sau và mất rất nhiều thời gian:
1. **Phân tích Video `rickroll.mp4`**: Dùng đủ mọi tool như `strings`, `exiftool`, `binwalk`, `ffmpeg` bóc tách âm thanh soi phổ âm (Spectrogram) hay đảo pha (Phase Inversion)... Kết quả: Video hoàn toàn "sạch".
2. **Quét thư mục (Dirb/Fuzzing)**: Cố gắng tìm `/robots.txt`, `.git/`, hay các thư mục ẩn liên quan đến tên "Ashley". Đều trả về 404 hoặc bị Cloudflare chặn.
3. **Phân tích Web & DNS**: Check cookie `cf_clearance`, Headers, DNS TXT records. Tất cả đều là cấu hình mặc định của Cloudflare và server, không có flag.

## 🕵️‍♂️ 2. Bước ngoặt: Phát hiện điểm mù `favicon.ico`
Sau khi bế tắc với các hướng tiếp cận thông thường, ta chuyển sang kiểm tra những tệp tin ngầm mà trình duyệt tự động gọi. Điểm mù lớn nhất trên các website chính là file `favicon.ico` (biểu tượng nhỏ trên tab trình duyệt).

Mặc dù trong Source Code không hề có thẻ `<link rel="icon">`, nhưng trình duyệt luôn tự động gửi request lấy file này. Thử tải file đó về bằng `curl` và kiểm tra bằng `exiftool`:

```bash
curl -O https://troll.blackpinker.com/favicon.ico
exiftool favicon.ico
```

**Kết quả chấn động:**
```text
File Type                       : WOFF2
File Type Extension             : woff2
MIME Type                       : font/woff2
```
Một file ảnh `.ico` lại có định dạng thực chất là **WOFF2 (Web Open Font Format)**. Đây là một file Font chữ! Tác giả đã dùng kỹ thuật đội lốt file cực kỳ tinh vi để giấu font mà không cần dùng thẻ `@font-face` trong CSS.

## 🔠 3. Phân tích Font (Typographic Steganography)
Đổi tên file thành `font_flag.woff2` và sử dụng công cụ phân tích font online [FontDrop!](https://fontdrop.info/) để soi cấu trúc bên trong.

Khi đọc phần Data của Font, ta phát hiện một sự can thiệp có chủ ý ở bảng **`GSUB` (Glyph Substitution Table - Bảng thay thế ký tự)**. Cụ thể, font này sử dụng tính năng **Ligature (Chữ ghép)**:

```json
{"substFormat":1,"coverage":{"format":1,"glyphs":[19]},"ligatureSets":[[{"ligGlyph":40,"components":[32,35,1,26,21,36,25,1,22,25,25,31,1,33,27,23,29,1,33,32,30,30,25,24,1,22,37,1,14,33,3,1,9,34,26,30,25,37,1,13,14,9,15]}]]}
```
Tra cứu các số trong mảng `components` với bảng mã `cmap` (Character to Glyph), dãy số trên khớp hoàn toàn với chuỗi:
👉 `o u   h a v e   b e e n   r i c k   r o l l e d   b y   M r .   A s h l e y   L M A O`

Điều này có nghĩa là: Bất cứ khi nào người dùng gõ chuẩn xác câu *"You have been rick rolled by Mr. Ashley LMAO"*, font chữ sẽ xóa câu đó đi và gọi ra một ký tự ẩn có ID là `40`.

Ngay sau đó, ở LookupType 2 của GSUB, Glyph `40` lại tiếp tục bị thay thế (Multiple Substitution) thành một mảng ID khổng lồ:
```json
[12, 10, 14, 18, 16, 2, 10, 17, 11, 38, 4, 33, 20, 28, 35, 34, 7, 20, 22, 5, 23, 6, 35, 34, 5, 20, 27, 7, 20, 27, 34, 20, 26, 27, 24, 24, 5, 31, 8, 8, 8, 39]
```
Đây chính là Flag! 

## 🔓 4. Dịch ngược mã (Cryptanalysis) & Lấy Flag
Vì tác giả không gán mã Unicode cho các ký tự của Flag nên ta không thể copy-paste được, mà phải tự dịch ngược mảng ID trên.

**Bước 1: Tìm quy luật Format**
10 số đầu tiên là: `12, 10, 14, 18, 16, 2, 10, 17, 11, 38`.
Biết format của giải là `HCMUS-CTF{`, ta dễ dàng lập được bảng đối chiếu:
* 12=H, 10=C, 14=M, 18=U, 16=S
* 2=-, 17=T, 11=F
* 38={ và số cuối cùng 39=}

**Bước 2: Tìm quy luật bảng chữ cái**
Quan sát bảng `cmap`, tác giả sắp xếp ID theo đúng bảng chữ cái Alphabet:
* Chữ cái in thường (a-y): Bắt đầu từ ID 21.
* Chữ số teencode (0, 3, 4, 7): Nằm ở các ID 4, 5, 6, 7.
* Các ký tự đặc biệt: `20` là `_`, `8` là dấu `?`.

**Bước 3: Dịch đoạn còn lại**
`4, 33, 20, 28, 35, 34, 7, 20, 22, 5, 23, 6, 35, 34, 5, 20, 27, 7, 20, 27, 34, 20, 26, 27, 24, 24, 5, 31, 8, 8, 8`

Áp dụng bảng đối chiếu, ta dịch được:
`0, r, _, j, u, s, 7, _, b, 3, c, 4, u, s, 3, _, i, 7, _, i, s, _, h, i, d, d, 3, n, ?, ?, ?`

Ghép lại hoàn chỉnh, ta có Flag:
🎉 **`HCMUS-CTF{0r_jus7_b3c4us3_i7_is_hidd3n???}`**

## 💡 Bài học rút ra (Takeaways)
1. **Đừng bao giờ bỏ qua `favicon.ico`:** Nó có thể là ảnh chứa Steganography, hoặc một file định dạng khác hoàn toàn đổi đuôi để ngụy trang.
2. **Kỹ thuật Typographical Steganography:** Lợi dụng bảng Ligature (GSUB) của chuẩn font OTF/TTF/WOFF để thay thế văn bản, ẩn giấu dữ liệu.
3. Khi làm dạng bài "Troll", mọi thứ đập vào mắt (Video, Cloudflare cookies, robots.txt) thường là Rabbit Hole để bào mòn sức kiên nhẫn của người chơi. Hãy check những request ngầm!