from Crypto.Cipher import AES
import gzip

# Mảng KEY từ mã nguồn (chuyển đổi số nguyên có dấu của Java sang byte của Python)
key_array =[120, -11, 67, -64, 3, -120, 71, -96, 55, 54, -72, 106, -58, 113, -128, -110, 94, -1, 17, -73, -100, 95, -113, 28, 66, 13, 10, 15, -119, 103, 43, -116]
key_bytes = bytes([(x + 256) % 256 for x in key_array])

# AAD (Additional Authenticated Data) được hardcode sau khi XOR
aad_bytes = b"bkisc01"

def decrypt_dex(input_file, output_file):
    try:
        with open(input_file, 'rb') as f:
            data = f.read()
            
        # Nếu đã là file dex (nhỡ apk đã được ai đó unpack sẵn)
        if data.startswith(b"dex\n"):
            print(f"File {input_file} đã là dạng DEX.")
            return

        # Dựa theo code Java: 12 byte đầu là nonce (IV)
        nonce = data[:12]
        ciphertext_and_tag = data[12:]
        
        # Thư viện Python yêu cầu tách riêng ciphertext và 16-byte tag (MAC)
        ciphertext = ciphertext_and_tag[:-16]
        tag = ciphertext_and_tag[-16:]
        
        # Tiến hành giải mã AES/GCM
        cipher = AES.new(key_bytes, AES.MODE_GCM, nonce=nonce)
        cipher.update(aad_bytes)
        compressed_data = cipher.decrypt_and_verify(ciphertext, tag)
        
        # Giải nén Gzip
        dex_data = gzip.decompress(compressed_data)
        
        with open(output_file, 'wb') as f:
            f.write(dex_data)
        print(f"[+] Giải mã thành công: {output_file}")
        
    except Exception as e:
        print(f"[-] Lỗi khi giải mã {input_file}: {e}")

# Chạy giải mã 2 file
decrypt_dex("hidden-main-activity.tmp", "classes_activity.dex")
decrypt_dex("hidden-main-application.tmp", "classes_application.dex")