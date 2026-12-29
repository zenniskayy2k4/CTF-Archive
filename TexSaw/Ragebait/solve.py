# Các giá trị hash từ hàm FUN_0042fe9c (Target values)
targets =[
    0x112996d9ae479fd,
    0x0efb70b2a601818,  # Lưu ý: Ghidra bỏ số 0 ở đầu
    0x11c799cc5063ac2,
    0x1100d35eadc1177
]

flag =[''] * 32

for i, t in enumerate(targets):
    val = t
    # Mỗi hash chứa đúng 8 ký tự (32 / 4 = 8)
    # Vì mã hóa từ trái qua phải, ta giải mã từ phải qua trái (dùng reversed loop)
    for j in range(7, -1, -1):
        flag[i + j * 4] = chr(val % 131)
        val //= 131

print("Flag tìm được là: " + "".join(flag))