from pwn import *

context.arch = 'amd64'

def dump_handlers():
    elf = ELF('./interpreter')
    
    # Danh sách các opcode cốt lõi của SCROP VM
    opcodes = {
        "LOAD": 0x10AD000,
        "JUMP": 0x70AD000,
        "GET": 0x9E7000,
        "FORGET": 0x49E7000,
        "FRAME": 0x57AC000,
        "CONS": 0xC0C0000,
        "LAMBDA": 0xBAAA000,
        "CALL": 0xCA11000,
        "RETURN": 0xDB22000,
        "DONE": 0xD0D0000
    }
    
    print("\n=== DUMPING SCROP VM HANDLERS ===")
    for name, addr in opcodes.items():
        print(f"\n--- Handler: {name} (0x{addr:x}) ---")
        try:
            # Đọc 64 bytes từ địa chỉ của opcode
            code = elf.read(addr, 64)
            # Cắt ngay tại lệnh `ret 8` (c2 08 00) để code gọn gàng
            idx = code.find(b'\xc2\x08\x00')
            if idx != -1:
                code = code[:idx+3]
            # Dịch ngược ra Assembly
            print(disasm(code, vma=addr))
        except Exception as e:
            print("Lỗi khi đọc:", e)

if __name__ == '__main__':
    dump_handlers()