# scanner.py
with open('space_usb.img', 'rb') as f:
    data = f.read()
    
pos = 0
while True:
    pos = data.find(b'TLM', pos)
    if pos == -1: break
    # Đọc byte sequence tại offset + 4
    seq = data[pos + 4]
    print(f"Tìm thấy TLM - Seq: {seq} tại Offset: {pos}")
    pos += 1