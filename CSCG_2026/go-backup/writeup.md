# Write-up: GO! Backup (Reverse Engineering)

**Flag:** `DHM{h1dd3n_1n_ch3cksums}`

---

## Đề bài

> A friendly GitHub enthusiast has just created his own backup tool written in sleek, modern Go!
> He built it to safeguard his most valuable data.
>
> Attached: binary `backup` + output `backup.pdf`
>
> It appears he backed up product codes, books, and payment card details.
> Perhaps he even included something else — something he didn't want to forget, something of great value.

---

## Bước 1: Phân tích tổng quan

Mở `backup.pdf` thấy 3 phần dữ liệu:
- **Products** — 8 barcode EAN-13
- **Books** — 8 mã ISBN-10
- **Cards** — 8 số thẻ tín dụng

Nhìn qua có vẻ bình thường. Nhưng đề bài hint rằng có thứ gì đó được giấu bên trong → phân tích binary.

---

## Bước 2: Phân tích binary (Ghidra dump)

Binary viết bằng **Go**, được decompile bằng Ghidra. Có 3 hàm sinh dữ liệu chính:

### FUN_00494ca0 — Tạo EAN-13 Barcode

```c
do {
    sum = 0;
    for (i = 0; i < 12; i++) {
        d[i] = random_digit();        // 0–9
        if (i % 2 == 1)
            sum += d[i] * 3;          // odd index × 3
        else
            sum += d[i] * 1;          // even index × 1
    }
} while (sum != target);              // ← target = ASCII của ký tự cần encode
// Chữ số thứ 13 = check digit EAN = (10 - sum%10) % 10
```

**Key insight:** `target` không phải là check digit thông thường — mà chính là **giá trị ASCII** của ký tự flag cần lưu. Binary retry sinh số ngẫu nhiên cho đến khi tổng bằng đúng ASCII value đó.

### FUN_00494fe0 — Tạo ISBN-10

```c
do {
    sum = 0;
    for (i = 0; i < 9; i++) {
        d[i] = random_digit();
        sum += d[i] * (i + 1);        // d[0]×1 + d[1]×2 + ... + d[8]×9
    }
} while (sum != target);              // ← target = ASCII
// Check digit thứ 10 = sum % 11 (nếu 10 → 'X')
```

### FUN_00495180 — Tạo Credit Card (Luhn)

```c
do {
    sum = 0;
    for (i = 0; i < 15; i++) {
        d[i] = random_digit();
        if (i % 2 == 0) {              // vị trí chẵn từ trái → nhân đôi
            val = d[i] * 2;
            if (val > 9) val -= 9;
        } else {
            val = d[i];
        }
        sum += val;
    }
} while (sum != target);              // ← target = ASCII
// Check digit thứ 16 = (10 - sum%10) % 10
```

### FUN_00495600 — main()

```c
// Đọc flag, duyệt từng ký tự rune
// Phân phối vào 3 loại theo vòng (lVar2 = 0, 1, 2):
if (lVar2 == 0) FUN_00494ca0();    // barcode
if (lVar2 == 1) FUN_00494fe0();    // isbn
if (lVar2 == 2) FUN_00495180();    // credit card
```

Như vậy mỗi ký tự của flag được encode tuần tự vào **barcode** (type 0), **isbn** (type 1), **credit card** (type 2), rồi quay vòng.

---

## Bước 3: Giải mã

Từng loại dữ liệu trong PDF được decode bằng cách **tính checksum** của các chữ số, kết quả là giá trị ASCII của ký tự flag.

### Barcodes → 8 ký tự đầu

| Barcode         | Sum | Ký tự |
|-----------------|-----|-------|
| 4932413071222   |  68 | D     |
| 9215337181228   |  72 | H     |
| 4055572232713   |  77 | M     |
| 3177777536937   | 123 | {     |
| 5194353145886   | 104 | h     |
| 8022631001531   |  49 | 1     |
| 2177559451930   | 100 | d     |
| 9375914288310   | 100 | d     |

### ISBNs → 8 ký tự tiếp

| ISBN            | Sum | Ký tự |
|-----------------|-----|-------|
| 0-024-00310-7   |  51 | 3     |
| 0-238-30610-0   | 110 | n     |
| 3-505-52102-7   |  95 | _     |
| 0-022-11111-5   |  49 | 1     |
| 6-052-75101-0   | 110 | n     |
| 8-323-17020-7   |  95 | _     |
| 6-422-29100-0   |  99 | c     |
| 5-112-73112-5   | 104 | h     |

### Credit Cards → 8 ký tự cuối

| Card               | Owner             | Sum | Ký tự |
|--------------------|-------------------|-----|-------|
| 5217 8047 6654 5209 | Jeanice Fetzer   |  51 | 3     |
| 4885 3738 2748 6781 | Michele Badon    |  99 | c     |
| 5839 8995 9849 6843 | Randy Lupo       | 107 | k     |
| 9587 9819 8899 9895 | Erasmo Wrona     | 115 | s     |
| 8837 9988 4989 4933 | Diego Fetzer     | 117 | u     |
| 8986 9899 9996 6281 | Tami Fetzer      | 109 | m     |
| 9999 9929 4769 3935 | Rebecka Damron   | 115 | s     |
| 9999 4893 9899 9945 | Marquis Mischke  | 125 | }     |

---

## Bước 4: Ghép flag

```
Barcodes: D H M { h 1 d d
ISBNs:    3 n _ 1 n _ c h
Cards:    3 c k s u m s }
→ DHM{h1dd3n_1n_ch3cksums}
```

---

## Flag

```
DHM{h1dd3n_1n_ch3cksums}
```

*"hidden in checksums"* — Flag được giấu trong chính **giá trị checksum** của mọi mã số trong file backup!

---

## Script giải (solve.py)

```python
# Xem file solve.py đi kèm
```

Chạy: `python3 solve.py`
