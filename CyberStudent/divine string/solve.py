from unicorn import *
from unicorn.x86_const import *
import re

# 1. Divine String (Shellcode)
CODE = b"jPTYX4SPXk9MHc49149hJGaaX5EB19PXHc1149hell0hell0hell0hell0hell0hell0hell0XXXXXXXHcqH1qHjPX4Q1AHHcyHHcqH1qHHcqL1qLHcqP1qPHcqT1qTHcqHh000NX5SCT51AHhAy0AX5p4op1ALh6zz6X5XONx1APh0i0iX5uZMc1ATXYYXXXYYTTYH31jYX4IPZjPX4QPXfuckjPTYX4SPXk9MHc49149hJGaaX5EBaaPXHc1149jAX4APHc9jdX4X"

# Địa chỉ bộ nhớ ảo
ADDRESS = 0x1000000 
STACK_BASE  = 0x2000000  
STACK_SIZE  = 1024 * 1024 # 1MB Stack

def solve():
    print("[*] Khoi tao CPU ao (x86_64)...")
    try:
        mu = Uc(UC_ARCH_X86, UC_MODE_64)

        # Map Code và Stack
        mu.mem_map(ADDRESS, 2 * 1024 * 1024)
        mu.mem_map(STACK_BASE, STACK_SIZE)

        # Ghi shellcode
        mu.mem_write(ADDRESS, CODE)

        # Setup Stack Pointer (RSP) ở đỉnh stack
        # Chừa ra một khoảng để shellcode thao tác
        rsp_addr = STACK_BASE + STACK_SIZE - 0x1000
        mu.reg_write(UC_X86_REG_RSP, rsp_addr)

        # Xóa sạch các thanh ghi về 0
        for reg in [UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, 
                    UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_RDI]:
            mu.reg_write(reg, 0)

        print("[*] Dang chay Shellcode (cho den khi crash)...")
        try:
            # Chạy code. Nó sẽ crash, nên ta dùng try-except
            mu.emu_start(ADDRESS, ADDRESS + len(CODE))
        except UcError as e:
            # Đây là điều ta mong chờ! Code đã chạy và crash.
            # Lúc này Flag đã nằm trên Stack.
            pass

        print("[*] Shellcode da dung. Dang quet Stack tim Flag...")
        
        # Đọc toàn bộ bộ nhớ Stack ra biến Python
        stack_data = mu.mem_read(STACK_BASE, STACK_SIZE)
        
        # Dùng Regex để tìm chuỗi bắt đầu bằng 'csd{' và kết thúc bằng '}'
        # b'...' là bytes pattern
        match = re.search(b'csd\{.*?\}', stack_data)
        
        if match:
            print(f"\nFlag: {match.group().decode()}")
        else:
            print("\n[-] Khong tim thay pattern 'csd{...}' trong stack.")
            # In thử vùng nhớ quanh đỉnh stack để debug nếu cần
            # print(stack_data[-0x200:].hex())

    except Exception as e:
        print(f"[-] Loi script: {e}")

if __name__ == '__main__':
    solve()