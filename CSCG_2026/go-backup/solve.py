#!/usr/bin/env python3
"""
CTF Challenge: GO! Backup
Flag format: DHM{...}

=== TỔNG QUAN ===
Binary là một tool backup viết bằng Go. Nó mã hóa flag bằng cách
nhúng từng ký tự ASCII vào CHECKSUM của các mã số sinh ra:
  - Barcode (EAN-13)  → 8 ký tự
  - ISBN-10           → 8 ký tự
  - Credit Card       → 8 ký tự

Mỗi generator nhận vào giá trị ASCII của ký tự cần lưu làm "target",
rồi sinh ngẫu nhiên các chữ số cho đến khi checksum = target.
Kết quả được in ra PDF backup.pdf.

=== PHÂN TÍCH GHIDRA DUMP ===

--- FUN_00494ca0: Tạo EAN-13 Barcode ---
  do {
    for i in 0..11:
      d[i] = random_digit()
      if i % 2 == 1:  sum += d[i] * 3
      else:           sum += d[i] * 1
  } while (sum != target)
  → Checksum EAN-13 = sum của 12 chữ số (odd index × 3, even index × 1)
  → Check digit thứ 13 = (10 - sum%10) % 10

--- FUN_00494fe0: Tạo ISBN-10 ---
  do {
    for i in 0..8:
      d[i] = random_digit()
      sum += d[i] * (i + 1)
  } while (sum != target)
  → Checksum ISBN-10 = Σ d[i] × (i+1) với i = 0..8
  → Check digit thứ 10 = sum % 11 (10 → 'X')

--- FUN_00495180: Tạo Credit Card (Luhn) ---
  do {
    for i in 0..14:  (lVar4 từ 14 xuống 0, local_a0 = 14 - lVar4 = i)
      d[i] = random_digit()
      if i % 2 == 0:  val = d[i]*2; if val>9: val-=9  (double even positions)
      else:           val = d[i]
      sum += val
  } while (sum != target)
  → Luhn sum của 15 chữ số (vị trí chẵn từ trái được nhân đôi)
  → Check digit thứ 16 = (10 - sum%10) % 10

--- FUN_00495600: main() ---
  Đọc flag từ args/env, duyệt từng rune (ký tự Unicode)
  Với mỗi rune, dựa vào type (lVar2 = 0, 1, 2):
    lVar2 == 0 → FUN_00494ca0 (barcode)
    lVar2 == 1 → FUN_00494fe0 (isbn)
    lVar2 == 2 → FUN_00495180 (credit card)
  Kết quả được append vào danh sách tương ứng, in ra PDF.

=== THỨ TỰ ĐỌC DỮ LIỆU TỪ PDF ===
backup.pdf có 3 section:
  - Products (Barcodes): đọc theo thứ tự trái→phải, trên→dưới (8 barcode)
  - Books (ISBNs): đọc theo thứ tự trái→phải, trên→dưới (8 ISBN)
  - Cards: đọc theo thứ tự trên→dưới (8 thẻ)
"""

# ===========================================================================
# DỮ LIỆU TỪ PDF
# ===========================================================================

# Barcodes - đọc theo cột trái→phải, hàng trên→dưới
BARCODES = [
    "4932413071222",   # hàng 1, cột trái
    "9215337181228",   # hàng 1, cột phải
    "4055572232713",   # hàng 2, cột trái
    "3177777536937",   # hàng 2, cột phải
    "5194353145886",   # hàng 3, cột trái
    "8022631001531",   # hàng 3, cột phải
    "2177559451930",   # hàng 4, cột trái
    "9375914288310",   # hàng 4, cột phải
]

# ISBNs - đọc cột trái trước, rồi cột phải
ISBNS = [
    "0-024-00310-7",
    "0-238-30610-0",
    "3-505-52102-7",
    "0-022-11111-5",
    "6-052-75101-0",
    "8-323-17020-7",
    "6-422-29100-0",
    "5-112-73112-5",
]

# Credit Cards (16 chữ số, bỏ dấu cách)
CARDS = [
    ("5217804766545209", "Jeanice Fetzer"),
    ("4885373827486781", "Michele Badon"),
    ("5839899598496843", "Randy Lupo"),
    ("9587981988999895", "Erasmo Wrona"),
    ("8837998849894933", "Diego Fetzer"),
    ("8986989999966281", "Tami Fetzer"),
    ("9999992947693935", "Rebecka Damron"),
    ("9999489398999945", "Marquis Mischke"),
]


# ===========================================================================
# THUẬT TOÁN GIẢI MÃ
# ===========================================================================

def decode_barcode(barcode_str):
    """
    Tính checksum EAN-13 của 12 chữ số đầu.
    Công thức: sum = Σ d[i] × (3 if i%2==1 else 1)
    Đây chính là giá trị ASCII của ký tự được mã hóa.
    """
    digits = [int(c) for c in barcode_str[:12]]
    total = sum(d * (3 if i % 2 == 1 else 1) for i, d in enumerate(digits))

    # Verify: check digit thứ 13 phải đúng
    expected_check = (10 - total % 10) % 10
    actual_check = int(barcode_str[12])
    assert expected_check == actual_check, \
        f"EAN check digit mismatch: expected {expected_check}, got {actual_check}"

    return total


def decode_isbn(isbn_str):
    """
    Tính checksum ISBN-10 của 9 chữ số đầu (bỏ dấu gạch và check digit).
    Công thức: sum = Σ d[i] × (i+1) với i = 0..8
    Đây chính là giá trị ASCII của ký tự được mã hóa.
    """
    # Lấy 9 chữ số đầu (bỏ dấu gạch và check digit)
    clean = isbn_str.replace("-", "")
    digits = [int(c) for c in clean[:9]]
    total = sum(d * (i + 1) for i, d in enumerate(digits))

    # Verify: check digit thứ 10 = total % 11
    remainder = total % 11
    expected_check = 'X' if remainder == 10 else str(remainder)
    actual_check = isbn_str[-1]
    assert expected_check == actual_check, \
        f"ISBN check digit mismatch: expected {expected_check}, got {actual_check}"

    return total


def decode_card(card_str):
    """
    Tính Luhn sum của 15 chữ số đầu.
    Công thức Luhn: vị trí chẵn (0-indexed từ trái) × 2 (nếu >9 thì -9), lẻ giữ nguyên.
    Đây chính là giá trị ASCII của ký tự được mã hóa.
    """
    card = card_str.replace(" ", "")
    digits = [int(c) for c in card[:15]]

    total = 0
    for i, d in enumerate(digits):
        if i % 2 == 0:   # vị trí chẵn từ trái → nhân đôi
            val = d * 2
            if val > 9:
                val -= 9
        else:
            val = d
        total += val

    # Verify: Luhn check digit thứ 16
    expected_check = (10 - total % 10) % 10
    actual_check = int(card[15])
    assert expected_check == actual_check, \
        f"Luhn check digit mismatch: expected {expected_check}, got {actual_check}"

    return total


# ===========================================================================
# GIẢI MÃ VÀ IN FLAG
# ===========================================================================

def solve():
    # --- Barcodes ---
    print("\n[+] BARCODES (EAN-13) → Checksum = ASCII value")
    barcode_chars = []
    for b in BARCODES:
        val = decode_barcode(b)
        c = chr(val)
        barcode_chars.append(c)
        check = (10 - val % 10) % 10
        print(f"    {b}  →  sum={val:3d}  →  '{c}'  (check digit: {check} ✓)")

    # --- ISBNs ---
    print("\n[+] ISBNs (ISBN-10) → Checksum = ASCII value")
    isbn_chars = []
    for raw in ISBNS:
        val = decode_isbn(raw)
        c = chr(val)
        isbn_chars.append(c)
        remainder = val % 11
        check_str = 'X' if remainder == 10 else str(remainder)
        print(f"    {raw}  →  sum={val:3d}  →  '{c}'  (check digit: {check_str} ✓)")

    # --- Credit Cards ---
    print("\n[+] CREDIT CARDS (Luhn) → Luhn sum = ASCII value")
    card_chars = []
    for card, name in CARDS:
        val = decode_card(card)
        c = chr(val)
        card_chars.append(c)
        luhn_check = (10 - val % 10) % 10
        print(f"    {card[:4]} {card[4:8]} {card[8:12]} {card[12:16]}  ({name:20s})  →  sum={val:3d}  →  '{c}'  (check: {luhn_check} ✓)")

    # --- Tổng hợp ---
    flag = ''.join(barcode_chars + isbn_chars + card_chars)

    print("\n" + "=" * 60)
    print(f"[+] Barcodes : {''.join(barcode_chars)}")
    print(f"[+] ISBNs    : {''.join(isbn_chars)}")
    print(f"[+] Cards    : {''.join(card_chars)}")
    print("=" * 60)
    print(f"\nFLAG: {flag}\n")

    return flag


if __name__ == "__main__":
    solve()
