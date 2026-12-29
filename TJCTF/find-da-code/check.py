from pwn import *
import re

host = 'tjc.tf'
port = 31004

def get_40_codes():
    """Chạy ngầm 1 phiên, nhập bừa để gom 40 mã hiển thị"""
    r = remote(host, port, level='error')
    r.recvuntil(b'=== SECURE TERMINAL LOGIN ===')
    
    codes = set()
    for stage in range(1, 5):
        r.recvuntil(f'Stage {stage}\n'.encode())
        for _ in range(10):
            line = r.recvline().decode()
            match = re.search(r'(0x[0-9A-Fa-f]{4})', line)
            if match:
                codes.add(match.group(1))
        
        r.recvuntil(f'Enter choice for stage {stage} (1-10): '.encode())
        # Nhập bừa '1' để server cho đi tiếp (Lợi dụng Delayed Validation)
        r.sendline(b'1') 
        
    r.close()
    return codes

def solve():
    # Tắt các log mạng rườm rà
    context.log_level = 'info'
    log.info("Đang thu thập 40 mã từ Phiên 1...")
    common_codes = get_40_codes()
    log.info(f"-> Phiên 1: Lấy được {len(common_codes)} mã.")
    
    # Chạy thêm các phiên khác cho đến khi lọc ra đúng 4 mã chung
    session = 1
    while len(common_codes) > 4:
        session += 1
        log.info(f"Đang thu thập 40 mã từ Phiên {session} để lọc...")
        new_codes = get_40_codes()
        # Lấy phần tử chung giữa các phiên
        common_codes = common_codes.intersection(new_codes)
        log.info(f"-> Sau Phiên {session}, giao tập còn lại: {len(common_codes)} mã.")
        
    if len(common_codes) < 4:
        log.error("Có lỗi! Số mã chung nhỏ hơn 4.")
        return
        
    correct_codes = list(common_codes)
    log.success(f"🎉 BINGO! 4 mã bí mật của bạn là: {correct_codes}")
    
    # ==========================================
    # Đăng nhập lần cuối và nhập 4 mã chính xác
    # ==========================================
    log.info("Bắt đầu phiên đăng nhập cuối để lấy Flag...")
    r = remote(host, port)
    r.recvuntil(b'=== SECURE TERMINAL LOGIN ===')
    
    for stage in range(1, 5):
        r.recvuntil(f'Stage {stage}\n'.encode())
        choices = []
        for _ in range(10):
            line = r.recvline().decode()
            match = re.search(r'(0x[0-9A-Fa-f]{4})', line)
            if match:
                choices.append(match.group(1))
                
        r.recvuntil(f'Enter choice for stage {stage} (1-10): '.encode())
        
        # Tìm mã đúng đang nằm ở vị trí nào trong 10 lựa chọn
        for i, code in enumerate(choices):
            if code in correct_codes:
                r.sendline(str(i + 1).encode())
                log.info(f"Stage {stage} -> Chọn mã {code} (Nhập {i + 1})")
                break

    log.success("Đã hoàn tất 4 vòng xác thực! Trả về màn hình để bạn nhận Flag:")
    r.interactive()

if __name__ == '__main__':
    solve()