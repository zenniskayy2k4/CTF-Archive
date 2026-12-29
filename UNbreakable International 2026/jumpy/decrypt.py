import angr
import claripy
import logging
import os

# Tắt cảnh báo rác của Angr (bao gồm cả cảnh báo Unicorn)
logging.getLogger('angr').setLevel('ERROR')

def solve():
    print("[*] Khởi động Angr (Sẽ mất vài phút vì thiếu Unicorn, xin hãy kiên nhẫn)...")
    
    proj = angr.Project('./jumpy_patched', auto_load_libs=True)
    
    if not os.path.exists('enc_backup.sky'):
        print("[-] Lỗi: Không tìm thấy file enc_backup.sky")
        return
        
    with open('enc_backup.sky', 'rb') as f:
        target_enc = f.read()
        
    length = len(target_enc)
    print(f"[*] Chiều dài chuỗi mục tiêu: {length} bytes")

    # 1. Khai báo 96 byte đầu vào dưới dạng biến toán học (Symbolic variables)
    flag_chars = [claripy.BVS(f'c_{i}', 8) for i in range(length)]
    flag = claripy.Concat(*flag_chars)

    # 2. Nạp trạng thái đầu vào
    state = proj.factory.full_init_state(stdin=flag)

    # 3. RÀNG BUỘC DUY NHẤT: Bắt đầu bằng "UNB{"
    # (Đã loại bỏ ràng buộc >= 0x20 để Z3 có thể thoải mái tìm ra các byte Padding)
    prefix = b"UNB{"
    for i, c in enumerate(prefix):
        state.solver.add(flag_chars[i] == c)

    simgr = proj.factory.simulation_manager(state)
    
    # Mốc thời gian dừng lại: Lệnh call write()
    WRITE_ADDR = 0x402963
    
    print("[*] Angr đang giải quyết OLLVM...")
    simgr.explore(find=WRITE_ADDR)

    if simgr.found:
        found = simgr.found[0]
        rsi = found.regs.rsi 
        
        print("[+] Đã tới đích! Đang ép phương trình Z3 khớp với enc_backup.sky...")
        
        # Thiết lập phương trình: Kết quả mô phỏng = Dữ liệu file mã hóa
        for i in range(length):
            mem = found.memory.load(rsi + i, 1)
            found.solver.add(mem == target_enc[i])
            
        # Lấy kết quả
        if found.satisfiable():
            ans = found.solver.eval(flag, cast_to=bytes)
            # In ra Flag (Các byte padding sẽ hiển thị dưới dạng ký tự lạ ở cuối, bạn chỉ cần copy trong dấu {})
            print(f"\n[🎉🎉🎉] TÌM THẤY FLAG: {ans.decode(errors='ignore')}")
        else:
            print("\n[-] Lỗi: Phương trình vô nghiệm (UNSAT).")
    else:
        print("\n[-] Lỗi: Không tới được hàm write.")

if __name__ == '__main__':
    solve()