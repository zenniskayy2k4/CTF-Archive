import binascii

bram1 = [
    "85c4d834ef22d4b989d975ce78ebd3405fa9d7fe2f53040695f36fc62fdf2de9",
    "4dae5f63ca800319a219922c878382b2042fa4cdccdb8c36e5f52f3e4b25edbf",
    "b2e631e07d1eb7c2668faca8a8a281cf95319e83cb5e2b4e99443ba536189203",
    "c7cdaaae5946de3c9caee12ea2628a47f915286c2baaa8db852721e3ff8aeae6",
    "b38b73fc542cabf0e0042f00b1f984421a8f24fa3d7eca72027a937fa9a57071",
    "75102ed9eed416f8b952d0bb2db7e5d16cdac02f5e90c3ca24b8126137044e48",
    "b23dc192a95f0c6b677412424eb52e6cf301b96b267ef4eac6b49a342e317d8c",
    "572d44ac3633a04b29c0dfb57023d812b6aa51fae993732dd138b4cb500eecc9",
]

bram2 = [
    "9854016121a420813020fa94adc019e72a04ce401f713c6f85e4bf3c74cd7c5c",
    "82a16f4ae1e67d28fcd5c7058c56c52a6a6ff7c5fd62edaa6bba1d5384e56bb7",
    "000044012cbc32274a0d8de50b3d2aef85f8556c77c735a0182f47bfb874c67d",
]

def extract_bram(bram_data):
    full_data = b""
    for line in bram_data:
        full_data += binascii.unhexlify(line)[::-1]
    return full_data

data1 = extract_bram(bram1)
data2 = extract_bram(bram2)

print("\n--- Kịch bản 1: Phép XOR ---")
try:
    flag_xor = bytearray()
    for i in range(len(data2)):
        if data2[i] == 0: break # Dừng khi gặp byte đệm 0x00
        flag_xor.append(data1[i] ^ data2[i])
    print(flag_xor.decode('ascii', errors='ignore'))
except Exception as e:
    print("Kịch bản 1 thất bại:", e)

print("\n--- Kịch bản 2: Bảng tra cứu S-box Inverse ---")
try:
    flag_sbox = bytearray()
    for i in range(len(data2)):
        byte = data2[i]
        if byte == 0: break # Dừng khi gặp byte đệm 0x00
        # Tìm địa chỉ (vị trí) của byte đó trong BRAM 1
        original_char = data1.index(byte)
        flag_sbox.append(original_char)
    print(flag_sbox.decode('ascii'))
except ValueError:
    print("Kịch bản 2 thất bại: Có byte trong Ciphertext không tồn tại trong S-box!")
except Exception as e:
    print("Kịch bản 2 thất bại:", e)