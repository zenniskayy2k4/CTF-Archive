# Đọc file kịch bản
with open("Space Pilot 3000 Transcript.txt", "r", encoding="utf-8") as f:
    text = f.read()

# 1. LOẠI BỎ CHUỖI RÁC ĐỂ KHÔI PHỤC TẦN SUẤT GỐC
text = text.replace(" {Fake_Flag_For_Reasons}}", "").replace("{Fake_Flag_For_Reasons}}", "")

numbers =[390, 1002, 580, 1314, 191, 1589, 33, 1526, 141, 762, 352, 88, 1293, 379, 50]
flag_content = ""

# 2. Quét tìm ký tự khớp chính xác 100%
# Dùng sorted(set()) để kết quả luôn nhất quán và không bị random
for num in numbers:
    for char in sorted(set(text)):
        if text.count(char) == num:
            flag_content += char
            break

print(f"DawgCTF{{{flag_content}}}")