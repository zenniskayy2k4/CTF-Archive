with open("dump.luac", "rb") as f:
    data = f.read()

# Header chuẩn của Lua 5.4 
standard_header = b"\x1bLua\x54\x00\x19\x93\r\n\x1a\n\x04\x08\x04\x08\x08\x78\x56\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x28\x77\x40"

# Bỏ qua 44 byte đầu của Satellua, thay bằng Header chuẩn
with open("standard.luac", "wb") as f:
    f.write(standard_header + data[44:])