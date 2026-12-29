Chào bạn, đây là một bài CTF dạng Reverse Engineering khá thú vị. Dựa vào mã C (decompiled từ Ghidra) bạn cung cấp, mục tiêu của bài này là tìm ra **Activation Key** (License) để vượt qua các bước kiểm tra (check) và mở khóa các tính năng trả phí, từ đó lấy được cờ (flag/receipt).

Dưới đây là từng bước phân tích để giải quyết bài toán này:

### 1. Phân tích luồng thực thi chính (`FUN_001019b0`)
Trong hàm `FUN_001019b0` (hàm main), chương trình sẽ:
1. Yêu cầu bạn nhập một chuỗi làm `license> ` (lưu vào `local_d8`).
2. Cắt bỏ ký tự xuống dòng `\n` (`FUN_00101229`).
3. Kiểm tra xem có phải "demo license" không bằng `FUN_001018a8`. Hàm này kiểm tra chuỗi có bắt đầu bằng `RH-DEMO-` hay không. Nếu đúng, nó chỉ mở khóa bản trial (chưa phải mục tiêu của chúng ta).
4. Nếu không phải demo, nó sẽ đưa input của bạn qua 3 hàm kiểm tra (check):
   - `FUN_0010127b(local_d8)`
   - `FUN_0010135c(local_d8)`
   - `FUN_00101637(local_d8)`
5. Nếu vượt qua cả 3 check, nó sẽ giải mã ra một `builder secret` (`FUN_00101660`), in ra màn hình và yêu cầu bạn nhập lại secret đó. Nếu nhập đúng, nó sẽ giải mã và in ra flag (`FUN_00101747`).

Nhiệm vụ của chúng ta là dịch ngược 2 hàm check đầu tiên để ghép lại thành License Key.

---

### 2. Dịch ngược Check 1 (`FUN_0010127b`)
Hàm này kiểm tra cấu trúc cơ bản của key:
- `sVar1 == 0x14` -> Key có độ dài chính xác là **20 ký tự**.
- `param_1[0] == 'R'` -> Ký tự thứ 0 là **`R`**.
- `param_1[1] == param_1[0] - 10` -> Mã ASCII của 'R' là 82, 82 - 10 = 72 (ký tự **`H`**).
- `param_1[2] == '-'`.
- `param_1[8] == param_1[2]` -> Ký tự thứ 8 là **`-`**.
- `param_1[13] == param_1[2]` -> Ký tự thứ 13 là **`-`**.
- `param_1[3] == 'T'`.
- `param_1[4] == 'R'`.
- `param_1[7] == 'L'`.

=> Từ hàm này, ta có form của key là: **`RH-TR..L-....-......`** (Mỗi dấu chấm là 1 ký tự).

---

### 3. Dịch ngược Check 2 (`FUN_0010135c`)
Hàm này chứa các điều kiện toán học gắt gao hơn cho các ký tự còn thiếu:

**a) Kiểm tra các ký tự ở vị trí 5 và 6:**
- `param_1[5] == 'I'` -> Ký tự thứ 5 là **`I`**.
- `param_1[6] == 'A'` -> Ký tự thứ 6 là **`A`**.
*(Xác minh lại các điều kiện đi kèm của C: 'A' + 'R' + 'I' = 65 + 82 + 73 = 220 = `0xdc`, đúng với điều kiện `== 0xdc` trong code).*
=> Block đầu tiên hoàn chỉnh là: **`RH-TRIAL-`**

**b) Kiểm tra block số (từ index 9 đến 12):**
```c
for (local_10 = 9; local_10 < 0xd; local_10 = local_10 + 1) {
    if ((*(char *)(local_10 + param_1) < '0') || ('9' < *(char *)(local_10 + param_1))) return 0;
    local_14 = *(char *)(local_10 + param_1) + -0x30 + local_14 * 10;
}
if (local_14 == 0x7ea) ...
```
Đoạn này chuyển 4 ký tự từ index 9 đến 12 thành số nguyên (kiểu atoi) và bắt buộc số này phải bằng `0x7ea`.
Đổi `0x7ea` từ Hex sang Decimal, ta được **`2026`**.
=> Key tính đến thời điểm này: **`RH-TRIAL-2026-`**

**c) Kiểm tra block cuối (từ index 14 đến 19):**
- `[14]=='O', [15]=='P', [16]=='E', [17]=='N'` -> Block cuối bắt đầu bằng chữ **`OPEN`**.
- `[18] == '!'` -> Ký tự thứ 18 là dấu chấm than **`!`**.
- `[19] == [18]` -> Ký tự thứ 19 cũng là **`!`**.
*(Xác minh lại điều kiện tính tổng tổng các index từ 14->19: O(79) + P(80) + E(69) + N(78) + !(33) + !(33) = 372 = `0x174`, khớp hoàn toàn).*

=> **License Key hoàn chỉnh là:** `RH-TRIAL-2026-OPEN!!`

---

### 4. Check 3 (`FUN_00101637`)
Hàm này thực chất gọi `FUN_001015d9` để băm (hash) cái key bạn vừa nhập và so sánh với giá trị `-0x3899d5a9`. Vì các hàm Check 1 và Check 2 đã "cố định" 100% từng ký tự của chuỗi 20 ký tự này không có sự thay thế nào khác, nên chuỗi `RH-TRIAL-2026-OPEN!!` chắc chắn là chuỗi duy nhất hợp lệ vượt qua được cả 3 check.

---

### 5. Cách lấy Flag / Giải bài
Trong mã C ở trên, bước sinh Flag phụ thuộc vào các biến bộ nhớ như `DAT_00102020` và `DAT_00102040` (chỉ tồn tại trong file nhị phân lúc chạy). Nên cách giải dễ nhất là thực thi file nhị phân đó:

1. Chạy file bài thi trong Terminal Linux: `./riffhack_builder` (hoặc tên file của bài).
2. Khi được hỏi `license> `, hãy nhập:
   **`RH-TRIAL-2026-OPEN!!`**
3. Chương trình sẽ in ra thông báo vượt qua stage one: `stage one accepted. builder secret recovered:` kèm theo một chuỗi **Secret**.
4. Copy chuỗi Secret đó.
5. Ở prompt tiếp theo `builder secret> `, dán chuỗi bạn vừa copy vào và ấn Enter.
6. Chương trình sẽ in ra: `paid builder receipt unlocked:` kèm theo **Flag** của bạn!


```bash
zenniskayy@ZennisKayy:.../CTF/RIFFHACK Black Market Break-In/Riffhack License Forger$ ./1782035205_riffhack_license_forger
riffhack license forger // paid builder unlock
vendor: riffhack-labs
enter activation key to unlock the builder
license> RH-TRIAL-2026-OPEN!!
stage one accepted. builder secret recovered:
FORGE-STAGE-2
builder secret> FORGE-STAGE-2
paid builder receipt unlocked:
bitctf{{r1ff_l1c3n53_m4k3r_unl0ck3d}}
```