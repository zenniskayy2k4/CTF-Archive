import pefile
import os

def extract_and_decrypt(input_exe, output_exe):
    try:
        pe = pefile.PE(input_exe)
        resource_data = None

        # Tìm Resource ID 101 (0x65) loại RCDATA (10)
        if hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
            for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                if resource_type.id == 10: 
                    for resource_id in resource_type.directory.entries:
                        if resource_id.id == 0x65:
                            data_rva = resource_id.directory.entries[0].data.struct.OffsetToData
                            size = resource_id.directory.entries[0].data.struct.Size
                            resource_data = pe.get_data(data_rva, size)
                            break

        if not resource_data:
            pe.close()
            return None # Đã tới lõi

        # Tính toán XOR Key dựa trên Header 'M' (0x4D) của file PE
        xor_key = resource_data[0] ^ ord('M')
        char = chr(xor_key)
        
        # Giải mã và lưu file cho lớp kế tiếp
        decrypted_data = bytes([b ^ xor_key for b in resource_data])
        with open(output_exe, 'wb') as f:
            f.write(decrypted_data)
        
        pe.close()
        return char

    except Exception as e:
        print(f"[!] Lỗi tại file {input_exe}: {e}")
        return None

if __name__ == "__main__":
    current_file = "nucleus21.exe" 
    layer = 1
    flag_chars = []
    
    print("--- Đang bắt đầu quá trình giải mã tự động ---")
    
    while True:
        next_file = f"layer_{layer}.exe"
        char = extract_and_decrypt(current_file, next_file)
        
        if char is None:
            break
            
        print(f"[+] Layer {layer:02d}: Found '{char}'")
        flag_chars.append(char)
        current_file = next_file
        layer += 1

    # Đảo ngược danh sách vì chúng ta bóc từ ngoài vào trong
    full_flag = "".join(flag_chars[::-1])
    
    print(f"FLAG: {full_flag}")
    
    # Dọn dẹp các file tạm nếu bạn muốn
    for i in range(1, layer): os.remove(f"layer_{i}.exe")