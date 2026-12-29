import struct

def final_solve():
    # Key từ IP Server: 198.51.100.45
    key = [198, 51, 100, 45]
    
    try:
        with open("unique_seqs.txt", "r") as f:
            # Chỉ lấy các giá trị duy nhất và giữ đúng thứ tự xuất hiện
            seq_list = [int(line.strip()) for line in f if line.strip()]
    except FileNotFoundError:
        print("Lỗi: Bạn cần tạo file unique_seqs.txt bằng tshark trước!")
        return

    full_payload = bytearray()
    
    for seq in seq_list:
        # Chuyển số 32-bit thành 4 bytes
        b = struct.pack(">I", seq)
        # XOR từng byte với octet tương ứng của IP
        decrypted_chunk = bytes([b[j] ^ key[j] for j in range(4)])
        full_payload.extend(decrypted_chunk)

    # Vì manh mối '1ehC' và '4}f1' xuất hiện, chúng ta cần đảo ngược toàn bộ 
    # Hoặc đảo ngược theo từng cụm 4 byte. Hãy thử đảo ngược toàn bộ trước:
    final_output = full_payload[::-1]

    # Lưu kết quả ra file để kiểm tra
    with open("the_flag_discovered.txt", "wb") as f:
        f.write(final_output)

    # In kết quả đọc được
    import string
    printable = "".join(chr(c) if 32 <= c <= 126 else "" for c in final_output)
    
    print("\n" + "="*50)
    print("KẾT QUẢ GIẢI MÃ:")
    print(printable)
    print("="*50)

    if "IIITL" in printable:
        start = printable.find("IIITL")
        end = printable.find("}", start) + 1
        print(f"\n🚩 FLAG CỦA BẠN: {printable[start:end]}")

final_solve()