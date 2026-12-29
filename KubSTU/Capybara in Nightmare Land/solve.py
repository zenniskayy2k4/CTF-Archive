# Đoạn hex của encrypted_flag
encrypted = bytes.fromhex("0544053b20384f3a03333a6b3d49334b6f71573e482f09370605004e")

# Thay "KEY_CUA_BAN" bằng chuỗi 19 ký tự bạn vừa tìm được
key = "N1ghtm4r3_C4py_2026" 

# Tiến hành giải mã XOR
flag = ''.join(chr(b ^ ord(key[i % len(key)])) for i, b in enumerate(encrypted))

print("Flag:", flag)