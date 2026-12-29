# 🚩 Write-up CTF KubSTU - Web: Deadlock

## 1. Phân tích đề bài (Recon & OSINT)
Đề bài cung cấp cho chúng ta các thông tin cực kỳ quan trọng:
*   **Tên bài:** `Deadlock` (Bế tắc/Treo). Đây là một thuật ngữ thường xuất hiện trong các bài về **HTTP Request Smuggling** (khi Frontend và Backend lệch pha, đợi dữ liệu của nhau dẫn đến treo kết nối).
*   **Gợi ý:** *"Там сям. Туда сюда фронтенд в бэкенд... Возьми флаг из /admin"* (Chỗ này chỗ kia. Qua lại từ frontend đến backend... Lấy cờ từ /admin). Điều này khẳng định hệ thống có kiến trúc Reverse Proxy (Frontend đứng trước Backend).
*   **Hình ảnh Capybara:** Để lộ màn hình Burp Suite với request gửi đến đường dẫn `/`, có header `Host: admin.challenge.local:8081` và `X-Admin-Access: true`. Kết quả trả về `200 OK` nhưng kèm thông báo lỗi: `Welcome. Admin is restricted.`
*   **Mục tiêu:** 2 IP: `155.212.217.42:5000` và `159.194.199.67:5000`. Cho sẵn lệnh `nc` thay vì web URL bình thường.

## 2. Bước 1: Vượt qua cái bẫy "Deadlock"
Khi dùng `curl` hoặc `nc` kết nối thẳng vào IP `155.212.217.42:5000`, kết nối bị treo vĩnh viễn (Deadlock/Tarpit). 
Thử nghiệm với IP thứ hai `159.194.199.67:5000` thì server trả về bình thường. 
👉 **Kết luận 1:** Server 155 là một cái bẫy hoặc bị cấu hình chỉ nhận internal traffic. **Server 159 là cánh cổng duy nhất (Entry point).**

## 3. Bước 2: Tấn công SSRF & Đi tìm "Nguyên nhân bị Restricted"
Biết rằng Frontend lắng nghe ở cổng `5000` và Backend ở cổng `8081` (từ ảnh), chúng ta áp dụng gợi ý *"Tuda syuda"* (Qua lại giữa các server). Chúng ta dùng Frontend 159 như một Proxy để bắn thẳng Request vào Backend (cổng 8081).

Tuy nhiên, dù có gửi đầy đủ Header giả mạo Admin:
```http
GET http://127.0.0.1:8081/admin HTTP/1.1
Host: admin.challenge.local:8081
X-Admin-Access: true
```
Kết quả vẫn nhận được `Welcome. Admin is restricted.`.

👉 **Tại sao?** Vì khi đi qua Frontend Proxy (159), Proxy này đã làm tròn nhiệm vụ của nó: Nó tự động dán thêm một Header như `X-Forwarded-For: <IP_thực_của_hacker>` vào Request trước khi gửi cho Backend. Backend đọc được IP lạ, biết ta không phải người nhà nên từ chối, bất kể ta có set `X-Admin-Access: true` hay không.

## 4. Bước 3: Đòn Quyết Định - HTTP Request Smuggling (CL.TE)
Để vượt qua việc bị Proxy "dán nhãn", chúng ta phải dùng kỹ thuật **HTTP Request Smuggling**. 
Mục đích: Giấu Request độc hại (chứa `/admin`) vào bên trong phần thân (Body) của một Request hợp lệ. Proxy sẽ chỉ kiểm tra cái "vỏ" bên ngoài, không dán nhãn IP vào cái lõi bên trong. Khi qua đến Backend, Backend sẽ bóc tách ra và xử lý cái "lõi" độc hại một cách hoàn toàn sạch sẽ.

Dựa vào kết quả cuối cùng, **CL.TE Smuggling** (Content-Length / Transfer-Encoding) là lỗ hổng tồn tại trên cụm `http://127.0.0.1:8081/` của server 159.

**Payload thành công hoạt động như sau:**
```http
POST http://127.0.0.1:8081/ HTTP/1.1
Host: 127.0.0.1:8081
Content-Length: 146
Transfer-Encoding: chunked

0

GET /admin HTTP/1.1
Host: admin.challenge.local:8081
X-Admin-Access: true
X-Forwarded-For: 127.0.0.1
X-Real-IP: 127.0.0.1
Connection: close

```

*   **Tại Frontend (Proxy 159):** Nó ưu tiên đọc header `Content-Length: 146`. Nó xem toàn bộ đoạn văn bản từ chữ `0` cho đến hết chữ `Connection: close` là **Phần thân (Body)** của 1 Request duy nhất. Nó vui vẻ chuyển tiếp cả cục này xuống Backend mà không can thiệp gì vào cái Body.
*   **Tại Backend (Cổng 8081):** Backend này lại ưu tiên đọc header `Transfer-Encoding: chunked`. 
    * Nó thấy `0\r\n\r\n` đầu tiên $\rightarrow$ Nó hiểu rằng Chunked Body của Request 1 đã kết thúc. Nó trả về kết quả cho Request 1.
    * Đột nhiên, trong bộ đệm (buffer) mạng vẫn còn sót lại một đoạn text (chính là cái lõi `GET /admin...`). Backend tưởng đây là Request thứ 2 được gửi tới qua cơ chế **HTTP Pipelining**!
    * Request thứ 2 này hoàn toàn lọt qua mắt Frontend, không bị dán nhãn IP thật của ta, mang đầy đủ quyền năng Admin (`X-Admin-Access: true`) và Fake IP nội bộ (`X-Forwarded-For: 127.0.0.1`).

## 5. Kết Quả
Backend vui vẻ xử lý Request thứ 2 bị buôn lậu và trả về HTML chứa lá cờ:
```html
<h1>Admin Panel</h1><p>Flag: KubSTU{Pipelined_Smuggling_Success_5521}</p>
```

*(Ghi chú: Lệnh `Connection: close` được đặt ở request lậu là một tiểu xảo tuyệt vời để ép Backend trả về toàn bộ cờ rồi mới ngắt kết nối mạng, ngăn chặn việc bị cắt ngang dữ liệu).*

---

### Bài học rút ra từ challenge:
1. **Đừng bao giờ tin tưởng hoàn toàn vào hình ảnh gợi ý:** Tác giả cố tình show ra bức ảnh thất bại (`Restricted`) để chúng ta tốn thời gian loay hoay với mớ Header vô dụng, trong khi cốt lõi nằm ở kiến trúc Routing.
2. **Hiểu rõ ý nghĩa tên bài:** Cụm từ `Deadlock` + `nc` chính là lời tuyên bố "hãy dùng Smuggling".
3. **Kỹ thuật kết hợp siêu đỉnh:** Phối hợp giữa Absolute URI SSRF (để đâm xuyên port) và HTTP Request Smuggling (để bypass bộ lọc Header) biến bài này thành một bài CTF Web cực kỳ chất lượng.