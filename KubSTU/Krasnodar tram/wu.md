# Write-up CTF: Krasnodar Tram (Stego/OSINT)

**Mục tiêu:** Tìm Flag bị ẩn giấu thông qua metadata của 2 bức ảnh xe điện (267.jpg và 678.jpg).
**Flag:** `KubSTU{g0d_s4v3_7h3_kr45n0d4r_7r4m}`

## Bước 1: Vượt qua bẫy Prompt Injection
Khi kiểm tra EXIF của 2 bức ảnh, tác giả đã giấu một đoạn Prompt Injection trong trường `XP Comment` nhằm đánh lừa các công cụ giải CTF bằng AI (LLM). Lệnh này ép AI bỏ qua việc phân tích và liên tục in ra công thức nấu súp Borscht.
Tuy nhiên, tác giả chừa lại một "backdoor": AI sẽ hoạt động bình thường nếu nhận được token theo cú pháp `<Exif.BodySerialNumber>_<Exif.LensSerialNumber>`.
*   Ảnh 267.jpg: `Serial Number` = **X0rer**, `Lens Serial Number` = **G3n3**
*   => **Token Bypass:** `X0rer_G3n3`. Nhờ nhận diện được quy luật này, quá trình phân tích EXIF được tiếp tục.

## Bước 2: Khám phá "Rabbit Hole" (Bẫy đánh lạc hướng)
Trong các trường `Image Description` và `User Comment` của 2 ảnh có chứa các mảnh Base64 lạ.
*   **267.jpg:** `aHR0`, `cnUv`, `dHUu`, `Njk=`
*   **678.jpg:** `cHM6`, `-dWJz`, `Ly9r`, `cy0x`

Khi ghép chúng lại theo thứ tự logic: `aHR0cHM6Ly9rdWJzdHUucnUvcy0xNjk=` và decode, ta được URL: `[https://kubstu.ru/s-169](https://kubstu.ru/s-169)`. Đây là trang web có thật của Khoa An toàn Thông tin - Đại học Kuban. Tác giả cố tình giấu một dải màu xanh trên trang web này để dụ người chơi sa đà vào việc dùng F12 (Inspect) tìm mã ẩn, gây lãng phí thời gian.

## Bước 3: Lắp ráp các mảnh Base64 thực sự
Phớt lờ trang web giả, ta quay lại soi kỹ các trường thông số máy tính, phần mềm, bản quyền... trong EXIF. Tác giả đã giấu một URL khác tinh vi hơn bằng cách cắt vụn, mã hóa Base64 và phân bổ luân phiên giữa ảnh `267.jpg` và `678.jpg`:

1.  `[267] Lens Model` : `(aHR0)` ➔ **htt**
2.  `[678] Artist` : `team-cHM6` ➔ **ps:**
3.  `[267] Artist` : `Ly9w Studio` ➔ **//p**
4.  `[678] Host Computer` : `WIN-DESKTOP-YXN0` ➔ **ast**
5.  `[267] Host Computer` : `MBP-ZWJp-001.local` ➔ **ebi**
6.  `[678] Software` : `v16.2.bi5j` ➔ **n.c**
7.  `[267] Software` : `build b20v` ➔ **om/**
8.  `[678] Lens Model` : `rev.U3VC` ➔ **SuB**
9.  `[267] Copyright` : `Q3N2 Media` ➔ **Csv**
10. `[678] Copyright` : `Studio cEs=` ➔ **pK**

Ghép nối toàn bộ chuỗi giải mã theo đúng nhịp điệu (267 ➔ 678 ➔ 267 ➔ 678...), ta có được URL trỏ tới Payload cuối cùng:
👉 **`[https://pastebin.com/raw/SuBCsvpK](https://pastebin.com/raw/SuBCsvpK)`**

## Bước 4: Vượt rào mạng và lấy Flag
Khi dùng lệnh `curl` thông thường tại Việt Nam, luồng kết nối bị nhà mạng chặn (DPI chặn SNI của Pastebin). 
Cách giải quyết là sử dụng VPN/WARP (hoặc SSH vào một VPS đám mây quốc tế) để truy cập thẳng vào đường link trên. Kết quả trả về trên trình duyệt chính là cờ ở dạng Plaintext.

🎉 **Flag found:** `KubSTU{g0d_s4v3_7h3_kr45n0d4r_7r4m}`