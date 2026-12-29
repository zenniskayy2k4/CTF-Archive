import angr
import claripy

# 1. Load binary
project = angr.Project('./solution', auto_load_libs=False)

# 2. Khởi tạo flag dưới dạng biến symbolic (dự đoán khoảng 25-30 ký tự)
flag_length = 27
flag_chars = [claripy.BVS(f'flag_{i}', 8) for i in range(flag_length)]
flag = claripy.Concat(*flag_chars + [claripy.BVV(b'\n')])

# 3. Tạo state khởi tạo với input là flag
extras = {
    angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY,
    angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS,
    angr.options.UNICORN  # Bật Unicorn Engine để chạy giả lập siêu tốc
}

state = project.factory.full_init_state(
    args=['./solution'],
    stdin=flag,
    add_options=extras
)

# Ràng buộc các ký tự trong flag phải là ký tự in được (printable ASCII)
for c in flag_chars:
    state.solver.add(c >= 0x20, c <= 0x7e)

# 4. Tạo bộ giả lập (Simulation Manager)
simgr = project.factory.simgr(state)

# 5. Định nghĩa điều kiện Success và Fail dựa vào output
def is_successful(state):
    stdout_output = state.posix.dumps(1)
    return b'You got it!' in stdout_output

def is_failed(state):
    stdout_output = state.posix.dumps(1)
    return b'Sorry' in stdout_output

# 6. Bắt đầu ép Angr tự tìm đường
print("Đang tìm đường đi...")
simgr.explore(find=is_successful, avoid=is_failed)

if simgr.found:
    solution_state = simgr.found[0]
    print("\n[+] Flag:", solution_state.posix.dumps(0).decode('utf-8'))
else:
    print("\n[-] Không tìm thấy đường đi. Có thể cần tăng flag_length.")