import re

with open('i_love_my_bf_part1.bf', 'r') as f:
    content = f.read()

# Tìm các đoạn bắt đầu bằng dấu phẩy và đếm số dấu cộng sau đó
matches = re.findall(r',\s*>\s*(\++)\s*>', content)
flag = "".join([chr(len(m)) for m in matches])

print(f"Flag: {flag}")