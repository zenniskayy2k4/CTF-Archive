# Write-up: DawgCTF - ZAP! I & II (Misc/OSINT)

## 1. Phân tích đối tượng (Reconnaissance)
Thử thách cung cấp hình ảnh về một vật thể lạ tìm thấy bên đường. Dựa vào hình dáng (dạng đĩa gốm có nắp kim loại), ta xác định đây là một **Sứ cách điện treo (Suspension Insulator)** dùng trong ngành điện lực.

Các thông số quan trọng quan sát được từ ảnh:
*   **Trên nắp kim loại (Cap):** Có chữ **"GE USA"** (General Electric) và con số **"1840"**.
*   **Trên phần gốm (Porcelain):** Có chữ **"LOCKE"** (Hãng Locke Insulator, đối tác của GE) và con số **"20000"**.
*   **Màu sắc:** Màu xám/trắng (Grey glaze).
*   **Kết nối:** Mặt dưới cho thấy kiểu kết nối **Ball-and-Socket** (Khớp cầu).
*   **Kích thước:** Gợi ý cho biết đường kính khoảng **10 inch**.

---

## 2. Giải quyết ZAP! I (Tìm số hiệu ST)
**Yêu cầu:** Tìm mã số **ST** (Suspension Type) theo hệ thống phân loại của **NIA** (National Insulator Association).

**Các bước thực hiện:**
1.  Truy cập trang chủ của NIA tại [nia.org](https://www.nia.org/).
2.  Vào mục **Gallery** -> **Suspension Insulators**.
3.  Dựa trên đặc điểm nắp kim loại hiện đại (sau năm 1930), ta chọn dải mã **ST-4000 to ST-4999 (Modern compression caps)**.
4.  Duyệt tìm hoặc tra cứu cơ sở dữ liệu với từ khóa "Locke" và số nắp "1840".
5.  Đối chiếu hình ảnh: Mã **ST-4626F** là loại sản xuất tại Mỹ (USA), hãng Locke, có đường kính 10 inch và tải trọng 20,000 lbs, khớp hoàn toàn với mẫu vật.

**Flag:** `DawgCTF{ST-4626F}`

---

## 3. Giải quyết ZAP! II (Tìm số hiệu Model/Catalogue)
**Yêu cầu:** Tìm Model Number (số hiệu danh mục) theo định dạng `XXSXXX`.

**Các bước thực hiện:**
1.  **Giải mã định dạng `XXSXXX`:** Đây là cách đặt mã hiệu sản phẩm của General Electric (GE) dành cho sứ cách điện:
    *   **2 chữ số đầu (XX):** Đại diện cho tải trọng cơ học (M&E Strength) tính bằng nghìn pound (k-lbs). Trong ảnh, sứ ghi **20000**, tương ứng với số **20**.
    *   **Ký tự "S":** Viết tắt của "Suspension" (Loại treo).
    *   **3 chữ số cuối (XXX):** Thường liên quan đến mã số thiết kế hoặc số hiệu nắp.
2.  **Liên kết dữ liệu:**
    *   Tải trọng 20,000 lbs -> **20S**.
    *   Số hiệu nắp dập trên vật thể là **1840**.
    *   Tra cứu các catalogue cũ của Locke/GE (ví dụ: Locke Catalog No. 37), mẫu sứ 10-inch, 20k lbs, khớp cầu sử dụng nắp 1840 được định danh là mã hiệu **20S840**. (Số 840 được lấy từ 3 số cuối của mã nắp).
3.  **Xác nhận:** Mã hiệu này rất phổ biến trong hạ tầng lưới điện Mỹ cho các dòng sứ 20,000 lbs của GE.

**Flag:** `DawgCTF{20S840}`

---

## 4. Tổng kết kiến thức
*   **Kỹ năng OSINT:** Tra cứu cơ sở dữ liệu chuyên ngành (NIA) thay vì chỉ tìm kiếm Google thông thường.
*   **Kỹ năng phân tích:** Hiểu ý nghĩa các ký tự dập nổi trên thiết bị công nghiệp để suy luận ra mã hiệu kỹ thuật.
*   **Kinh nghiệm CTF:** Chú ý định dạng Flag trong ví dụ (`30S255`) để tìm ra quy luật đặt mã của đối tượng.