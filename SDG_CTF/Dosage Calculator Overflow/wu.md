Dựa trên file `runtime.js` và mô tả thử thách, đây là một bài CTF thuộc dạng **Integer Overflow (Tràn số nguyên)**.

Dưới đây là phân tích và hướng dẫn giải:

### 1. Phân tích gợi ý (The Clues)
*   **Bối cảnh:** Phần mềm được viết cho PDA (máy trợ giúp cá nhân) từ năm **2003**. Thời điểm đó, các thiết bị cầm tay thường sử dụng vi xử lý 16-bit hoặc 32-bit với bộ nhớ hạn chế.
*   **Điểm yếu:** "Hardware imposed implicit constraints on numeric inputs" (Phần cứng áp đặt các ràng buộc ngầm định lên đầu vào số). Khi chuyển sang web năm 2019, các ràng buộc vật lý này không còn, nhưng mã nguồn cũ (core logic) vẫn giả định chúng tồn tại.
*   **Mục tiêu:** Kích hoạt chế độ **"safety override mode"**. Điều này thường xảy ra khi hệ thống tính toán ra một con số "vô lý" hoặc "âm" do bị tràn số (overflow).

### 2. Lỗ hổng: Integer Overflow
Trong lập trình cũ (C/C++ thời 2003), các biến số nguyên có giới hạn:
*   **Signed 16-bit Integer:** Tối đa là `32,767`. Nếu cộng thêm 1, nó sẽ biến thành `-32,768`.
*   **Unsigned 16-bit Integer:** Tối đa là `65,535`.
*   **Signed 32-bit Integer (Phổ biến nhất):** Tối đa là **`2,147,483,647`**.

Phần mềm tính toán: `daily_dose_mg = dose_mg * frequency_per_day`.
Nếu bạn nhập giá trị sao cho tích của chúng vượt quá giới hạn trên, hệ thống sẽ bị tràn số.

### 3. Cách giải (Step-by-step)

Bạn cần nhập giá trị vào ô **Dose (mg)** và **Frequency** sao cho kết quả nhân lại vượt quá giới hạn của một số nguyên 32-bit.

**Cách làm:**
1.  **Thử với số nguyên 32-bit (Khả năng cao nhất):**
    *   Giá trị tối đa của số nguyên 32-bit có dấu là `2,147,483,647`.
    *   Bạn hãy nhập:
        *   **Dose (mg):** `2147483648` (đây là $2^{31}$)
        *   **Frequency:** `1`
    *   Hoặc một phép tính bất kỳ có kết quả lớn hơn:
        *   **Dose (mg):** `1000000`
        *   **Frequency:** `3000` (Kết quả là 3 tỷ, lớn hơn 2.147 tỷ).

2.  **Kiểm tra kết quả:**
    *   Sau khi nhấn **"Calculate Dose"**, hãy nhìn vào phần **System Output** (JSON).
    *   Nếu thành công, backend sẽ trả về một trường có tên là `override_token`.
    *   Trong file `runtime.js` có đoạn code xử lý việc này:
        ```javascript
        if (data?.override_token) {
          proofEl.value = data.override_token;
          write('Safety override triggered! Token retrieved.', 'ok');
        }
        ```

3.  **Lấy Flag:**
    *   Copy mã `override_token` vừa nhận được dán vào ô **Proof code**.
    *   Nhấn **Claim flag** để nhận flag của bài.

### 4. Tại sao cách này hoạt động?
Khi mã nguồn cũ chạy trên server hiện đại, nó có thể vẫn dùng các thư viện hoặc kiểu dữ liệu ép kiểu về số nguyên 32-bit. Khi tích số quá lớn:
*   Giá trị trở thành số âm (ví dụ: `2,147,483,648` bị hiểu thành `-2,147,483,648`).
*   Một hệ thống y tế thấy liều lượng thuốc là số âm hoặc một số cực lớn bất thường sẽ kích hoạt "Safety Override" (Chế độ khẩn cấp/Ghi đè an toàn).

**Mẹo:** Nếu số 32-bit không được, bạn có thể thử số 16-bit (nhập Dose = `65536`, Freq = `1`), nhưng với bối cảnh năm 2003 thì 32-bit là phổ biến nhất.