with open("transawit", "rb") as f:
    data = f.read()

# Magic number của Font OpenType
magic = b"OTTO\x00\x0A\x00\x80\x00\x03\x00\x20CFF "

offsets = []
idx = data.find(magic)
while idx != -1:
    offsets.append(idx)
    idx = data.find(magic, idx + 1)

print(f"[+] Tìm thấy {len(offsets)} file font bị nhúng!")

for i, off in enumerate(offsets):
    font_name = f"font_{i}.otf"
    with open(font_name, "wb") as out:
        # Trích xuất dư ra 12KB, Harfbuzz/ttx sẽ tự bỏ rác phía sau
        out.write(data[off : off + 0x3000])
    print(f"[+] Đã lưu {font_name} tại offset {hex(off)}")