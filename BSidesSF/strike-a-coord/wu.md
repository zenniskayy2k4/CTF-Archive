# Write-up CTF: Strike a coord! (BSidesSF)

**Mục tiêu:** Xác định 14 nốt nhạc tương ứng với 14 địa danh trên thế giới để nhận Flag.
**Cơ chế:** Mỗi hình ảnh được cung cấp có một ô màu hồng (Mask) che đi một gợi ý. Người chơi phải chọn tấm ảnh đó trên web để thay đổi giao diện bàn phím (Theme), sau đó chọn phím có nhãn hoặc màu sắc khớp với vật bị che.

### Bảng tổng hợp đáp án chi tiết:

| STT | Địa danh (Location) | Vật bị che (Clue) | Chủ đề phím (Theme Logic) | Phím máy tính | Nốt nhạc |
|:---:|:---|:---|:---|:---:|:---:|
| **1** | **Bonn, Đức** (Beethoven-Haus) | Biển hiệu màu **Xanh dương** | Màu sắc (Theme 1) | **J** | **B4** |
| **2** | **Seoul, Hàn Quốc** (Gangnam) | Chữ cái **K** | Nhãn chữ (Theme 2) | **D** | **E4** |
| **3** | **Buenos Aires, Argentina** | Trạm vé xe màu **Vàng** | Màu sắc (Theme 3) | **G** | **G4** |
| **4** | **Rio de Janeiro, Brazil** | Biển báo màu **Nâu** | Màu sắc (Theme 4) | **T** | **F#4** |
| **5** | **Pattaya, Thái Lan** | Đơn vị tần số **Hz** | Đơn vị đo (Theme 5) | **D** | **E4** |
| **6** | **London, Anh** (Abbey Road) | Mã bưu chính **NW8** | La bàn (Theme 6) | **J** | **B4** |
| **7** | **Memphis, Mỹ** (Sun Studio) | Hình **Trái chuối** | Trái cây (Theme 7) | **H** | **A4** |
| **8** | **Los Angeles, Mỹ** (Hollywood) | Bộ vest màu **Xanh dương** | Màu sắc (Theme 8) | **T** | **F#4** |
| **9** | **Venice, Ý** (Teatro La Fenice) | Năm khánh thành **1792** | Năm lịch sử (Theme 9) | **D** | **E4** |
| **10** | **Vienna, Áo** (State Opera) | Hình **Ngôi sao** | Hình khối (Theme 10) | **G** | **G4** |
| **11** | **Stockholm, Thụy Điển** (ABBA) | Chữ **ABBA** | Chuỗi ký tự (Theme 11) | **T** | **F#4** |
| **12** | **Cleveland, Mỹ** (Rock Hall) | Chữ/Hình **Chìa khóa (Key)** | Đồ vật (Theme 12) | **E** | **D#4** |
| **13** | **Tokyo, Nhật Bản** (Roppongi) | Logo **Con mèo đen** | Con vật (Theme 13) | **F** | **F4** |
| **14** | **Circular Quay, Úc** | Biển hiệu màu **Hồng cam** | Màu sắc (Theme 14) | **J** | **B4** |

### Cách giải mã từ Code (Technical Analysis):
Dựa vào mảng `KEY_ORDER` trong mã nguồn:
`KEY_ORDER = ["A","W","S","E","D","F","T","G","Y","H","U","J"]`

Mỗi khi chọn một `image-tile`, các phím Piano sẽ được "nhuộm" lại nhãn (labels) hoặc màu (colors) theo các mảng `IMAGE_LABEL_THEMES` và `IMAGE_KEY_STYLE_THEMES`.

*   **Ví dụ hình 11 (Stockholm):** Chữ bị che là **ABBA**. Kiểm tra `IMAGE_LABEL_THEMES[10]`, chuỗi `"ABBA"` nằm ở index số 6. Đối chiếu `KEY_ORDER[6]` là phím **T** (Nốt F#4).
*   **Ví dụ hình 13 (Tokyo):** Hình bị che là **Con mèo**. Kiểm tra `IMAGE_KEY_ICON_THEMES[12]`, icon con mèo nằm ở index số 5. Đối chiếu `KEY_ORDER[5]` là phím **F** (Nốt F4).

### Chuỗi phím bấm cuối cùng (Final Sequence):
Để lấy Flag, bạn cần nhấn lần lượt các phím sau trên bàn phím máy tính:
**`J - D - G - T - D - J - H - T - D - G - T - E - F - J`**

Sau đó nhấn nút **Check**.

**Phần thưởng:** Một cửa sổ hiện lên chứa hình ảnh **Flag** của cuộc thi `CTF{...}`.

---
**Ghi chú OSINT:** Bài này rất thú vị ở chỗ nó bắt người chơi phải "du lịch" qua Google Street View từ châu Âu, châu Á sang châu Mỹ để nhận diện các chi tiết nhỏ nhất. Chúc mừng bạn đã "phá đảo" bài này!