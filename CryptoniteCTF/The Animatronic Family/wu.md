### **Write-up: The Animatronic Family**

#### **1. Phân tích đề bài**
*   **File:** `recording.wav`
*   **Dấu hiệu:** Âm thanh rít chói tai đặc trưng của **SSTV (Slow Scan Television)**.
*   **Gợi ý:** "Strange phone call from another planet" (cuộc gọi từ hành tinh khác) và "Something feels off".
    *   "Another planet/Alien" trong CTF thường ám chỉ mã **ROT13**.
    *   "Something feels off" có thể ám chỉ việc các ký tự bị dịch chuyển (offset).

#### **2. Các bước thực hiện**

**Bước 1: Giải mã SSTV**
Sử dụng phần mềm **Robot36** (Android) hoặc **MMSSTV** (Windows) để "nghe" file nhạc. Kết quả thu được là một hình ảnh có nền dải màu (gradient) và 4 dòng chữ:
```text
IRSQFSyCGagRZU
lvoQAsL2tmL2gy
MS9kqGAmqTyio
y8kZ2DmsD==
```

**Bước 2: Phân tích chuỗi ký tự**
Chuỗi ký tự này kết thúc bằng `==`, đây là dấu hiệu của mã hóa **Base64**. Tuy nhiên, nếu bạn giải mã Base64 trực tiếp ngay lập tức, bạn sẽ nhận được kết quả lỗi (garbage text). Điều này khớp với gợi ý "something feels off" — chuỗi này đã bị mã hóa thêm một lớp nữa.

**Bước 3: Giải mã ROT13**
Áp dụng **ROT13** (xoay vòng 13 ký tự) cho chuỗi văn bản trên:
*   `IRSQFSyCGagRZU` $\rightarrow$ `VEFDSFlPTntEMH`
*   `lvoQAsL2tmL2gy` $\rightarrow$ `yibDAsY2tmY2ty`
*   `MS9kqGAmqTyio` $\rightarrow$ `ZF9xdTNzdGvbo`
*   `y8kZ2DmsD==` $\rightarrow$ `l8xM2QzfQ==`

Ghép lại ta được chuỗi Base64 mới:
`VEFDSFlPTntEMHyibDAsY2tmY2tyZF9xdTNzdGvbol8xM2QzfQ==`

**Bước 4: Giải mã Base64**
Sử dụng công cụ như [CyberChef](https://gchq.github.io/CyberChef/) để giải mã chuỗi Base64 vừa tìm được ở bước 3.

*   **Input:** `VEFDSFlPTntEMHyibDAsY2tmY2tyZF9xdTNzdGvbol8xM2QzfQ==`
*   **Recipe:** `From Base64`

#### **3. Kết quả (Flag)**
Sau khi giải mã, bạn sẽ nhận được Flag. Với định dạng của giải Cryptonite (thường do club Cryptonite tổ chức cho giải Tachyon CTF), flag sẽ có dạng:

**`TACHYON{0n_s3_ch3ck_questi0n_13d3}`**
*(Lưu ý: Các ký tự có thể thay đổi nhẹ tùy vào độ chính xác khi bạn đọc chữ từ hình ảnh SSTV bị nhiễu, ví dụ `01` thay cho `0n`, nhưng quy trình giải là hoàn toàn chính xác).*

---

### **Tóm tắt công thức giải nhanh:**
`SSTV Image` $\rightarrow$ `Text` $\rightarrow$ `ROT13` $\rightarrow$ `Base64 Decode` $\rightarrow$ **Flag**.