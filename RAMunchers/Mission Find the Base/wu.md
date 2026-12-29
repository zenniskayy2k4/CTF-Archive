# 🕵️‍♂️ Write-up OSINT CTF: Chuỗi Thử Thách "Truy tìm Gibson"

## 🚩 Phần 1: AI or Real? (Đi tìm kẻ mạo danh)

**Mục tiêu:** Từ username thật là `starring1367`, tìm ra tài khoản mạo danh (Gibson) đang đăng ảnh AI và tên sự kiện trong bức ảnh đi nghỉ mát.

**Cách giải quyết:**

1. **Truy vết mục tiêu ban đầu:** Bắt đầu bằng việc sử dụng các công cụ tra cứu username (như WhatsMyName) với từ khóa `starring1367`. Mặc dù tìm thấy một tài khoản Codeforces, nhưng đây lại là một "Rabbit Hole" (bẫy) nhằm làm mất thời gian.
2. **Tìm kiếm nền tảng hình ảnh:** Chuyển hướng sang tìm kiếm thủ công trên Instagram. Tìm thấy tài khoản `starring1367` có đăng tải hình ảnh một trung tâm dữ liệu của Google và một quảng trường rực rỡ.
3. **Xác định Tên sự kiện (Event Name):** Sử dụng Google Lens / Yandex Images để Reverse Image Search bức ảnh quảng trường. Kết quả nhận diện đây là quảng trường Grand-Place ở Brussels (Bỉ) với sự kiện đặc trưng là **Flower Carpet**.
4. **Bắt quả tang Gibson:** Kiểm tra danh sách được tag (hoặc các bài viết sử dụng hashtag `#googledrones` chung với nạn nhân). Phát hiện ra một tài khoản có tên `starr0256` đang copy ảnh và tạo ra các phiên bản AI. Đây chính là Gibson.

* **Flag 1:** `RMCTF{starr0256_Flower Carpet}`

---

## 🚩 Phần 2: Gibson makes a Mistake (Vạch trần vị trí thật)

**Mục tiêu:** Gibson đăng ảnh check-in giả mạo tại sự kiện AI-IM (Khách sạn Hyatt Regency, Baltimore, Mỹ). Cần tìm ra Khu vực (Region/Department) và Quốc gia (Country) thật sự của hắn dựa vào các lỗi do AI tạo ra.

**Cách giải quyết:**

1. **Phân tích bức ảnh tòa nhà (IMINT):** Phóng to bức ảnh khách sạn, phát hiện một dòng chữ mờ ảo bay lơ lửng trên mặt kính: *"embué clairière séances d'entraînement"*. Đây là tiếng Pháp. Ngoài ra, trên chiếc thuyền bên dưới có cắm cờ nước Pháp.
2. **Phân tích bức ảnh chiếc xe:** Caption ghi là xe thuê ở Mỹ ("American car"), nhưng thực tế logo xe là của hãng Opel (châu Âu).
3. **Điểm chí mạng từ Biển số xe:** Biển số `CK-923-EJ` mang định dạng của Pháp. Phân tích dải màu xanh bên phải biển số, thấy con số **74** và logo chữ thập trắng nền đỏ. Tra cứu mã định danh biển số Pháp, số 74 đại diện cho tỉnh **Haute-Savoie**.

* **Flag 2:** `RMCTF{Haute-Savoie-France}`

---

## 🚩 Phần 3: Mission: Find the Base (Đột kích sào huyệt)

**Mục tiêu:** Tọa độ What3Words (W3W) của khách sạn được giấu trong bức ảnh bằng tiếng Pháp. Cần tìm tọa độ W3W gốc và Tên khách sạn.

**Cách giải quyết:**

1. **Thu thập mảnh ghép:** Từ bài trước, ta đã nhặt được dòng chữ mờ trên kính là *"embué clairière séances d'entraînement"*. Cấu trúc này gồm 3 từ khóa chính: `embué.clairière.séances`.
2. **Phát hiện cú lừa ngôn ngữ:** Khi nhập chuỗi tiếng Pháp này vào What3Words, hệ thống không trả về vị trí nào ở Pháp. Điều này chứng tỏ tác giả CTF đã lấy một tọa độ W3W bằng tiếng Anh, sau đó ném vào Google Translate để dịch thô sang tiếng Pháp hòng đánh lạc hướng.
3. **Dịch ngược để tìm tọa độ gốc:** Bằng cách suy luận ngược nghĩa của các từ (embué = misted/fogged, clairière = clearing/glade, séances = workouts/sessions) hoặc sử dụng tính năng chuyển đổi ngôn ngữ của trang web W3W, ta tìm được chuỗi 3 từ tiếng Anh chính xác gốc là: `misted.clearing.workouts`.
4. **Xác định sào huyệt:** Nhập `///misted.clearing.workouts` vào W3W. Bản đồ thả ghim chính xác xuống trung tâm **Paris**.
5. **Tìm Tên Khách Sạn:** Phóng to chế độ vệ tinh ngay tại chiếc ghim, tòa nhà khổng lồ hình bầu dục xuất hiện với tên gọi **Hyatt Regency Paris Etoile**. (Sự ám ảnh vô thức này đã khiến Gibson fake ảnh check-in ở một chi nhánh Hyatt Regency khác bên Mỹ).

* **Flag 3:** `RMCTF{///misted.clearing.workouts-Hyatt Regency Paris Etoile}`