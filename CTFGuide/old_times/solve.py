def decrypt_final(hex_str, name):
    data = list(bytearray.fromhex(hex_str))
    length = len(data)
    xor_coeff = 11
    magic = (~xor_coeff) & 15 # Kết quả là 4
    
    # 1. Đảo ngược Nibble Transform (Bước 3 cũ)
    for i in range(length):
        val = data[i]
        new_high = (val & 0xF0) >> 4
        new_low = val & 0x0F
        # Đưa nibble về vị trí cũ và khử XOR
        old_low = new_high ^ xor_coeff
        old_high = new_low ^ magic
        data[i] = ((old_high & 0x0F) << 4) | (old_low & 0x0F)

    # 2. Đảo ngược Swap (Bước 2 cũ)
    for i in range(0, length - 1, 2):
        data[i], data[i+1] = data[i+1], data[i]
            
    # 3. Đảo ngược XOR Nickname (Bước 1 cũ)
    j = 0
    nick_len = len(name)
    res = ""
    for i in range(length):
        res += chr(data[i] ^ ord(name[j]))
        j = (j + 1) % nick_len
        
    return res

vault_data = {
    "Defuser": "d5a72584d5d5f2a48484c4f5b4b5a6",
    "Pwner": "45f6d5c4279150f46504c1f6e044c694502585d495f6142426b4",
    "Samurai": "24f6a474349183152534",
    "Deadeye": "6487b5b435e0f234a076b5c5e524d506b4f464e0f214e5d5c504e075b476a48511",
    "Player": "358755c405b524f7551590e187f7e5a166a47187c5f5a091879650f180c5410775"
}

for name, hex_val in vault_data.items():
    print(f"{name}: {decrypt_final(hex_val, name)}")