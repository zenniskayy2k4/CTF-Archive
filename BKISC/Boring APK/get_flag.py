import os

def main():
    if not os.path.exists("libchecker_solved.so"):
        print("[-] LỖI: Không tìm thấy file libchecker_solved.so!")
        return

    with open("libchecker_solved.so", "rb") as f:
        data = f.read()

    # Base address của Ghidra mặc định là 0x100000
    GHIDRA_BASE = 0x100000

    # Vùng chứa dữ liệu tĩnh của Mê cung nằm quanh 0x16ca00 - 0x16cd00
    start_dump = 0x16ca00 - GHIDRA_BASE
    end_dump = 0x16cc00 - GHIDRA_BASE
    
    dump_bytes = data[start_dump:end_dump]
    
    print("[*] MAZE DATA DUMP:")
    hex_dump = ""
    for i, b in enumerate(dump_bytes):
        hex_dump += f"{b:02x} "
        if (i + 1) % 16 == 0:
            print(f"{hex(0x16ca00 + i - 15)}: {hex_dump}")
            hex_dump = ""

if __name__ == "__main__":
    main()