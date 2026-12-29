import base64

def caesar_unshift(text, shift=17):
    result = ""
    for char in text:
        if 'A' <= char <= 'Z':
            result += chr(65 + (ord(char) - 65 - shift + 26) % 26)
        elif 'a' <= char <= 'z':
            result += chr(97 + (ord(char) - 97 - shift + 26) % 26)
        else:
            result += char
    return result

def decode_part2(hex_str, key="secret"):
    # Hex to Bytes
    data = bytes.fromhex(hex_str)
    # XOR Decrypt
    xor_data = bytearray()
    for i in range(len(data)):
        xor_data.append(data[i] ^ ord(key[i % len(key)]))
    # Base64 Decode
    try:
        # Thêm padding nếu thiếu
        missing_padding = len(xor_data) % 4
        if missing_padding:
            xor_data += b'=' * (4 - missing_padding)
        decoded = base64.b64decode(xor_data)
        return decoded.decode('utf-8')
    except Exception as e:
        return f"[Lỗi Base64: {xor_data}]"

def decode_part3(text):
    # ROT13
    rot13 = ""
    for char in text:
        if 'A' <= char <= 'Z':
            rot13 += chr(65 + (ord(char) - 65 + 13) % 26)
        elif 'a' <= char <= 'z':
            rot13 += chr(97 + (ord(char) - 97 + 13) % 26)
        else:
            rot13 += char
    # Reverse
    return rot13[::-1]

# Dữ liệu đầu vào từ server của bạn
p1_raw = "ZZZKC{i1tb_45"
p2_hex = "1721260800224b1d2d245c073e57000807134e58"
p3_raw = "A01G4P5HSO0}q"

part1 = caesar_unshift(p1_raw)
part2 = decode_part2(p2_hex)
part3 = decode_part3(p3_raw)

print(f"Part 1: {part1}")
print(f"Part 2: {part2}")
print(f"Part 3: {part3}")

# Thử ghép theo logic thông thường
print("-" * 20)
print(f"Full Flag Suggestion: {part1}{part2}{part3}")