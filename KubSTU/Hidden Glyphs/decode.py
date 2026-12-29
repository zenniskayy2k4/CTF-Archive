# Mảng chiều rộng (Widths) lấy từ Object 70, bỏ qua các số 500 (placeholder) ở cuối
widths = [
    750, 1170, 980, 830, 840, 850, 1230, 1160, 1210, 1120, 510, 950, 510, 
    950, 1020, 480, 1100, 1160, 950, 1190, 490, 1000, 1160, 1040, 530, 
    950, 520, 1140, 510, 950, 1160, 1140, 490, 990, 1070, 1210, 1250
]

# Chia 10 và chuyển đổi sang mã ASCII
flag = "".join(chr(w // 10) for w in widths)

print(flag)