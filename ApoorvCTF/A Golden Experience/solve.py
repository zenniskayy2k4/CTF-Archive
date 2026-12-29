with open("requiem", "rb") as f:
    data = f.read()

# Chữ "apoorv" khi XOR với 0x5A sẽ thành b";*55(,"
# Ta dùng nó làm signature để tìm vị trí flag trong binary
magic_bytes = bytes([c ^ 0x5A for c in b"apoorv"])

idx = data.find(magic_bytes)

if idx != -1:
    print(f"[+] Tìm thấy encrypted flag tại offset: {hex(idx)}")
    flag = ""
    # Giải mã dần cho đến khi gặp dấu ngoặc nhọn đóng '}'
    while True:
        char = chr(data[idx] ^ 0x5A)
        flag += char
        idx += 1
        if char == '}':
            break
    print(f"[+] FLAG: {flag}")
else:
    print("[-] Không tìm thấy!")