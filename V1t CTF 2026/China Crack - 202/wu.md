Để giải bài này, tôi cần phân tích kỹ các leak và tìm cách khôi phục keystream words.Để tôi phân tích bài này từ đầu:Chỉ có **1 flag hợp lệ** kết thúc bằng `}`. Hãy xác nhận lại:Tất cả điều kiện đều thỏa mãn. 🎉

---

## Giải thích cách giải

### Phân tích bài toán

Có 11 keystream words (32-bit mỗi cái) được ZUC tạo ra. Bài cho 3 loại leak:

- **leak2[i]** = `((words[i] * 0x45d9f3b) ^ (words[i] >> 16)) & 0xFFFF` — 16 bit thông tin
- **leak3[i]** = số bit 1 trong `words[i]` (popcount)
- **leak1[i]** = `((words[i] ^ words[i+1]) * 0x9e3779b1 >> 24) & 0xFF` — liên kết 2 từ liên tiếp

### Kỹ thuật khai thác

**Bước 1 — Giải từng word từ leak2 + leak3:**

Từ `leak2[i]` ta nhận ra rằng phần lower 16 bits của tích `w * 0x45d9f3b` chỉ phụ thuộc vào lower 16 bits của `w`. Vì vậy:
```
h16 = (l16 * 0x45d9f3b) & 0xFFFF  XOR  leak2[i]
```
Duyệt 65536 giá trị `l16`, suy ra `h16`, tạo thành `w = h16<<16 | l16`, rồi lọc theo `popcount == leak3[i]`. Ra ~1000–9000 ứng viên/word.

**Bước 2 — Xác định word[0] từ known-plaintext:**

Flag bắt đầu bằng `V1T{` → XOR với cipher cho ra word[0] chính xác = `0x24a14039`.

**Bước 3 — Chain filtering với leak1:**

Dùng BFS forward, pruning bằng:
- `leak1[i]` để lọc các cặp liên tiếp hợp lệ
- CRC32 của `flag[:16]` phải đúng sau word[3]
- Mọi byte giải mã phải là ASCII in được

**Bước 4 — Xác định flag duy nhất:**

Chỉ 1 trong 41 chain cuối tạo ra flag kết thúc bằng `}`.

### FLAG

```
V1T{7fK9xL2mQp8ZrT5uWc3Yd6Hs0AaBbCcDdEeFf}
```