### Write-up: Office Switching

**Category:** OSINT

**Context:** Tên admin Gibson vừa tái cấu trúc lại vị trí văn phòng. Nhiệm vụ của chúng ta là tìm xem nhóm **Infrastructure** đã bị bế đi đâu. Định dạng flag: `RMCTF{XXXXXXXXXXXX}`.

#### Bước 1: Soi Source Code (Initial Recon)

Bắt đầu với URL đề cho: `[https://bluepeakcyber.co.uk/](https://bluepeakcyber.co.uk/)`. Trang báo đang bảo trì, chả có form hay nút nào bấm được. Bài toán tĩnh thế này thì auto F12 soi source code trước.

* **Hint 1:** Ở trang HTML, thấy một email bị Cloudflare bọc lại. Xài tool hoặc đoạn script có sẵn trong source decode ra được: `internal.it@bluepeakcyber.co.uk`.
* **Hint 2 (Cốt lõi):** Kéo xuống cuối source code, bắt được một quả comment do dev bỏ quên:
`<!-- synced footers from internalit.bluepeakcyber -->`
=> Xác định được target tiếp theo là subdomain: **`internalit.bluepeakcyber.co.uk`**.

#### Bước 2: Enum Subdomain & Cú lừa Cloudflare

Thử gửi request xem `internalit` có sống không:

```bash
curl -I https://internalit.bluepeakcyber.co.uk

```

Trang trả về `HTTP/2 200` và header `server: cloudflare`.
Đề bài nhắc nhiều đến "Switching" (ám chỉ Layer 2 - MAC Address) và flag dài đúng 12 ký tự. Bình thường gặp case này, anh em hay dùng trick lấy IPv6 (`AAAA` record) rồi tính ngược SLAAC (EUI-64) để moi địa chỉ MAC của server ra.
Nhưng vì server đang nấp sau Cloudflare, check IPv6 chỉ ra IP của proxy chứ không phải máy chủ gốc. Tới đây là dính ngõ cụt (rabbit hole).

#### Bước 3: Quay xe về Basic (Pivoting)

Đã kẹt ở subdomain thì phải lùi lại root domain để đào thêm. Một thói quen tốt khi làm OSINT là **luôn kiểm tra TXT record của domain chính**, vì admin hay giấu token xác thực (Google, O365...) hoặc note linh tinh ở đây.
Táng ngay lệnh dig:

```bash
dig TXT bluepeakcyber.co.uk

```

Kết quả lòi ra một đoạn note vàng ngọc:

> *"Legacy systems have been left running while the new infrastructure is under maintenance. To contact the infrastructure team get in contact with support@coventry.r032.bluepeakcyber.co.uk"*

Bingo! Đội hạ tầng (Infrastructure team) đã được chuyển về nhánh `coventry.r032`.

#### Bước 4: Lượm lúa (The Flag)

Có được subdomain mới cực kỳ cụ thể là `coventry.r032.bluepeakcyber.co.uk`, việc còn lại quá đơn giản. Cứ cào hết các bản ghi DNS cơ bản (A, AAAA, TXT) của nó.

```bash
dig TXT coventry.r032.bluepeakcyber.co.uk

```

Server trả lời cực kỳ thẳng thắn:
`"RMCTF{DN5_1S_PUBLIC}"`

**Flag:** `RMCTF{DN5_1S_PUBLIC}`