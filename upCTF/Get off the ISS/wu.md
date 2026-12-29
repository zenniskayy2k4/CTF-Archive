# Write-up: Get off the ISS (Misc/Radio Frequency)

## 1. Phân tích bài toán
*   **Đề bài:** Cho 3 trạm thu sóng (Station A, B, C) với tọa độ GPS cụ thể. Mỗi trạm sử dụng ăng-ten định hướng cao và **quay liên tục**.
*   **Dữ liệu:** File `.sigmf-data` (tín hiệu IQ thô) và `.sigmf-meta` (thông số kỹ thuật: Sample rate 500kHz, định dạng `cf32_le`).
*   **Dữ kiện quan trọng:**
    *   Tại thời điểm $t=0$, ăng-ten chỉ hướng **Bắc (0°)**.
    *   Ăng-ten quay theo chiều kim đồng hồ.
    *   Khi ăng-ten chĩa thẳng vào nguồn phát (Jammer), cường độ tín hiệu (Magnitude) sẽ đạt mức cực đại (Peak).

## 2. Ý tưởng giải quyết
Mục tiêu là tìm góc phương vị (Bearing/Angle of Arrival) từ mỗi trạm đến Jammer, sau đó dùng phương pháp **Giao hội (Triangulation)** để tìm điểm giao nhau của 3 hướng sóng.

1.  **Xử lý tín hiệu IQ:** Đọc file dữ liệu thô, tính biên độ tín hiệu ($Mag = \sqrt{I^2 + Q^2}$).
2.  **Xác định chu kỳ quay:** Tìm khoảng cách giữa các đỉnh sóng liên tiếp để biết ăng-ten quay một vòng 360° mất bao nhiêu lâu (số lượng samples).
3.  **Tính toán góc hướng:** 
    *   Tìm vị trí sample tại đỉnh sóng đầu tiên ($Sample_{peak}$).
    *   Tính góc: $Angle = \frac{Sample_{peak}}{Sample_{vòng\_quay}} \times 360^\circ$.
4.  **Định vị:** Vẽ 3 tia từ 3 trạm trên bản đồ, giao điểm chính là vị trí cần tìm.

## 3. Thực hiện chi tiết

### Bước 1: Trích xuất góc hướng từ dữ liệu IQ
Sử dụng Python để tìm trọng tâm của búp sóng (thay vì chỉ tìm điểm cao nhất để tránh sai số do nhiễu).

```python
import numpy as np

def get_angle(filename):
    data = np.fromfile(filename, dtype=np.complex64)
    mag = np.abs(data)
    
    # Làm mượt tín hiệu bằng Moving Average
    window = 5000
    mag_smooth = np.convolve(mag, np.ones(window)/window, mode='valid')
    
    # Tìm chu kỳ quay (Tác giả thiết kế chuẩn 10s/vòng = 5.000.000 samples)
    rotation_period = 5000000 
    
    # Tìm đỉnh sóng đầu tiên (lấy trung bình vùng đỉnh để chính xác)
    threshold = np.max(mag_smooth) * 0.9
    peak_indices = np.where(mag_smooth > threshold)[0]
    
    # Lấy trung bình cộng các index của búp sóng đầu tiên
    first_pulse_indices = peak_indices[peak_indices < rotation_period]
    center_sample = np.mean(first_pulse_indices)
    
    return (center_sample / rotation_period) * 360
```

**Kết quả tính toán:**
*   **Trạm A:** $100.8^\circ$
*   **Trạm B:** $64.8^\circ$
*   **Trạm C:** $316.8^\circ$

### Bước 2: Vẽ bản đồ và Giao hội
Sử dụng thư viện `folium` để vẽ các tia từ tọa độ trạm theo góc đã tính.

*   **Tọa độ trạm A:** (41.167916, -8.688654)
*   **Tọa độ trạm B:** (41.144564, -8.675381)
*   **Tọa độ trạm C:** (41.141390, -8.609071)

Khi vẽ 3 đường thẳng này trên bản đồ thành phố Porto (Bồ Đào Nha), chúng cắt nhau chính xác tại một tòa nhà.

## 4. Kết luận
*   **Vị trí Jammer:** Giao điểm của 3 tia nằm tại khu vực gần ngã tư đường *Rua dos Vanzeleres* và *Rua Fernandes Costa*.
*   **Flag:** Sau khi click vào vị trí chính xác trên hệ thống Validation, hệ thống trả về Flag.

**Bài học rút ra:**
*   Trong các bài toán RF, thời gian ($t$) có thể quy đổi thành không gian (góc quay) nếu biết tốc độ vận động của thiết bị.
*   Việc xử lý nhiễu (smoothing) và lấy trọng tâm búp sóng là cực kỳ quan trọng để đạt độ chính xác cao trong Triangulation.