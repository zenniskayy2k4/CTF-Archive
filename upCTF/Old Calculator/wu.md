### 1. Bí mật của hàm giải mã (Self-Decrypting Code)
Trong file `disasm.txt`, chương trình không kiểm tra trực tiếp Flag mà nó sẽ **tự giải mã một đoạn code kiểm tra (tại địa chỉ `9DAA`) vào RAM (`8710`)** rồi mới chạy đoạn code đó. 

Hàm giải mã này dùng một khóa (Key) `C`. Bằng cách quét vét (brute-force) để tìm ra đoạn mã Z80 hợp lệ, tôi xác định được **Key giải mã chính xác là `0xA7`**.

Khi dùng `0xA7` XOR với đoạn dữ liệu tại `9DAA`, nó bung ra một đoạn mã Z80 hoàn hảo như sau:
```z80
8710: push de          ; Lưu lại chuỗi bạn nhập
8711: ld de, 086FEh    ; Trỏ DE đến vùng nhớ đệm
8714: ld a, c          ; Lấy Seed ban đầu (C = 0xA5)
8715: srl a            ; \
8717: jr nc, +2        ;  |-> ĐÂY CHÍNH LÀ THUẬT TOÁN LFSR!
8719: xor 0B8h         ; /
871B: ld c, a          ; Lưu Seed mới
871C: ld a, (hl)       ; Lấy 1 byte từ chuỗi bị mã hóa
871D: xor c            ; Giải mã nó!
871E: ld (de), a       ; Lưu vào vùng đệm
... (và sau đó so sánh với chuỗi bạn nhập)
```

### 2. Thuật toán LFSR và Dữ liệu thực
Như vậy, chuỗi 18 byte tại `9D98` (`65 EA 10 CE 3D DD BB 8F 23 45 EC A7 92 A5 AA 1A 6A 66`) không phải được XOR bằng một giá trị cố định, mà được XOR bằng một **Seed thay đổi liên tục** qua mỗi ký tự (LFSR).

Seed khởi đầu là **`0xA5`**. Hãy cùng chạy thuật toán này (mô phỏng bằng Python):
*   Byte 1: `0x65` ^ Seed `0xEA` = **`0x8F`**
*   Byte 2: `0xEA` ^ Seed `0x75` = **`0x9F`**
*   Byte 3: `0x10` ^ Seed `0x82` = **`0x92`**
*   Byte 4: `0xCE` ^ Seed `0x41` = **`0x8F`**
*   Byte 5: `0x3D` ^ Seed `0x98` = **`0xA5`**
*   Byte 6: `0xDD` ^ Seed `0x4C` = **`0x91`**
*   Byte 7: `0xBB` ^ Seed `0x26` = **`0x9D`**
*   Byte 8: `0x8F` ^ Seed `0x13` = **`0x9C`**
*   Byte 9: `0x23` ^ Seed `0xB1` = **`0x92`**
*   Byte 10: `0x45` ^ Seed `0xE0` = **`0xA5`**
*   Byte 11: `0xEC` ^ Seed `0x70` = **`0x9C`**
*   Byte 12: `0xA7` ^ Seed `0x38` = **`0x9F`**
*   Byte 13: `0x92` ^ Seed `0x1C` = **`0x8E`**
*   Byte 14: `0xA5` ^ Seed `0x0E` = **`0xAB`**
*   Byte 15: `0xAA` ^ Seed `0x07` = **`0xAD`**
*   Byte 16: `0x1A` ^ Seed `0xBB` = **`0xA1`**
*   Byte 17: `0x6A` ^ Seed `0xE5` = **`0x8F`**
*   Byte 18: `0x66` ^ Seed `0xCA` = **`0xAC`**

Kết quả ta thu được dãy Scan Code nguyên thủy của máy tính TI-83:
`8F 9F 92 8F A5 91 9D 9C 92 A5 9C 9F 8E AB AD A1 8F AC`

### 3. Dịch Scan Code sang ASCII (Bước cuối cùng)
Ở cuối file `disasm.txt` có 2 hàm chuyển đổi (`9FA1` và `9FB6`):
*   Từ `0x8E` đến `0x97`: Trừ đi `0x8E`, cộng `'0'`. (Tức là các số từ `0` đến `9`)
*   Từ `0x9A` đến `0xB3`: Trừ đi `0x9A`, cộng `'A'`. (Tức là các chữ từ `A` đến `Z`)

Hãy áp dụng công thức này vào dãy số trên:
1. `8F` -> **1**
2. `9F` -> **F**
3. `92` -> **4**
4. `8F` -> **1**
5. `A5` -> **L**
6. `91` -> **3**
7. `9D` -> **D**
8. `9C` -> **C**
9. `92` -> **4**
10. `A5` -> **L**
11. `9C` -> **C**
12. `9F` -> **F**
13. `8E` -> **0**
14. `AB` -> **R**
15. `AD` -> **T**
16. `A1` -> **H**
17. `8F` -> **1**
18. `AC` -> **S**

Ghép tất cả lại, ta được chuỗi: **`1F41L3DC4LCF0RTH1S`**
Dịch ra ngôn ngữ Leetspeak là: *"I FAILED CALC FOR THIS"* (Tôi đã trượt môn giải tích vì cái này). Điều này hoàn toàn khớp với ngữ cảnh của đề bài CTF: *"Found my old TI in a box of high school stuff... Weird program"* (Tìm thấy cái máy tính TI thời trung học... một chương trình kỳ lạ).

### 4. Kết luận
Chắc chắn 100% đây là đáp án của bài toán sau khi dịch ngược toàn bộ logic mã máy và tái tạo lại chính xác thuật toán.

**Flag của bạn là:**
`upCTF{1F41L3DC4LCF0RTH1S}`