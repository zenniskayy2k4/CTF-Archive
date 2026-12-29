import struct
import sys

def xor_data(data, key):
    """XOR data với một repeating key"""
    return bytes([data[i] ^ key[i % len(key)] for i in range(len(data))])

def recover_flag(img_path, known_prefix=b"CTF{"):
    with open(img_path, "rb") as f:
        # Seek tới offset của custom filesystem
        f.seek(0x1000)
        header = f.read(16)
        
        if len(header) < 16:
            print("[-] Error: Image too small.")
            return

        # Unpack header
        magic, block_size, total_blocks, flag_inode = struct.unpack('<4s H I I 2x', header)
        
        if magic != b'TBFS':
            print(f"[-] Error: Invalid Magic {magic}. Are you at 0x1000?")
            return

        print(f"[+] Found Custom Filesystem (TBFS)!")
        print(f"    Block Size: {block_size}")
        print(f"    Total Blocks: {total_blocks}")
        print(f"    Flag Inode: 0x{flag_inode:X}")
        
        recovered_data = b""
        for i in range(total_blocks):
            offset = flag_inode + (i * block_size)
            f.seek(offset)
            # Đọc 4 byte mỗi block theo như logic gốc
            chunk = f.read(4)
            recovered_data += chunk
            
        print(f"\n[+] Raw Recovered Hex: {recovered_data.hex()}")
        
        # Thử nghiệm Known-Plaintext Attack
        if len(recovered_data) >= len(known_prefix):
            print(f"\n[+] Attempting XOR decryption using prefix: '{known_prefix.decode('utf-8')}'")
            # Suy ra key bằng cách XOR raw data với format cờ đã biết
            derived_key = xor_data(recovered_data[:len(known_prefix)], known_prefix)
            print(f"    Derived Key (Hex): {derived_key.hex()}")
            
            # Giải mã toàn bộ payload với key vừa tìm được
            flag = xor_data(recovered_data, derived_key)
            print(f"\n[!] Decoded Payload: {flag}")
            
            # Nếu string in ra bị lỗi font, bạn có thể kiểm tra dạng hex
            # print(f"[!] Decoded Hex: {flag.hex()}")
        else:
            print("[-] Payload quá ngắn để thực hiện KPA.")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 parser.py <challenge.img> [known_prefix]")
    else:
        prefix = sys.argv[2].encode() if len(sys.argv) > 2 else b"TBCTF{"
        recover_flag(sys.argv[1], known_prefix=prefix)