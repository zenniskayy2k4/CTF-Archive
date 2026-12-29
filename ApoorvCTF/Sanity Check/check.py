import re

# Đọc file chứa văn bản bạn copy từ Notepad++
input_file = "secret.txt"

with open(input_file, "r", encoding="utf-8") as f:
    content = f.read()

# Mapping Base 5
mapping = {
    '\u200c': '0', # ZWNJ
    '\u200d': '1', # ZWJ
    '\u202a': '2', # LRE
    '\u202c': '3', # PDF
    '\ufeff': '4'  # ZWNBSP
}

# Bước 1: Lấy tất cả các ký tự ẩn xuất hiện trong văn bản
hidden_chars = "".join([mapping[c] for c in content if c in mapping])

# Bước 2: Chia thành từng cụm 7 ký tự (mỗi cụm là 1 ký tự ASCII)
decoded_str = ""
for i in range(0, len(hidden_chars), 7):
    chunk = hidden_chars[i:i+7]
    if len(chunk) == 7:
        # Chuyển từ Base 5 sang Decimal (hệ 10)
        char_code = int(chunk, 5)
        decoded_str += chr(char_code)

# Bước 3: Định dạng kết quả theo yêu cầu của bạn (\x00 + ký tự)
final_result = "".join(f"\\x00{c}" for c in decoded_str)

print("--- KẾT QUẢ GIẢI MÃ ---")
print(final_result)
print("\n--- CHUỖI GỐC (FLAG) ---")
print(decoded_str)