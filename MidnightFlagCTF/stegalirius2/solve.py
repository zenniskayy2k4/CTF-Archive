import re

with open("mctf.py", "r") as f:
    content = f.read()

# Tìm tất cả các giá trị trong eval(str(X))
numbers = re.findall(r"eval\(str\((\d+)\)\)", content)

bits = ""
bytes_list = []

for i in range(0, len(numbers), 2):
    # Mỗi byte được tạo từ 2 số X giống nhau trong cặp 'is'
    # Ví dụ: eval(str(207)) is eval(str(207))
    # Chúng ta lấy số đó ra để so sánh
    n1 = numbers[i]
    n2 = numbers[i+1]
    
    # Giả lập logic của Python: 
    # Trong Python thực tế, 'is' với số lớn sẽ trả về False (0)
    # Các số nhỏ (thường <= 256) sẽ trả về True (1)
    bit = "1" if int(n1) <= 256 else "0" 
    bits += bit
    
    if len(bits) == 8:
        bytes_list.append(int(bits, 2))
        bits = ""

with open("flag.jpg", "wb") as f:
    f.write(bytes(bytes_list))

print("Xong! Kiểm tra file flag.jpg nhé.")