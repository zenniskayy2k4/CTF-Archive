import gdb

base = 0x555555554000

class Bp_WRGSBASE(gdb.Breakpoint):
    def stop(self):
        gdb.execute(f"set $rip = {base + 0x154d}")
        return False  # False = tự động continue

class Bp_XBEGIN1(gdb.Breakpoint):
    def stop(self):
        gdb.execute(f"set $rip = {base + 0x1563}")
        gdb.execute("set $eax = 0xffffffff")
        return False

class Bp_XBEGIN2(gdb.Breakpoint):
    def stop(self):
        gdb.execute(f"set $rip = {base + 0x1579}")
        gdb.execute("set $eax = 0xffffffff")
        return False

class Bp_XTEST_RDGSBASE(gdb.Breakpoint):
    def stop(self):
        gdb.execute(f"set $rip = {base + 0x15a7}")
        gdb.execute("set $rbp = 0x70e71c5389d")
        gdb.execute("set $r9 = 0x4600000000") # Bơm hạt giống toán học CHUẨN
        return False

class Bp_XEND(gdb.Breakpoint):
    def stop(self):
        gdb.execute(f"set $rip = {base + 0x16c1}")
        return False

# Đặt các breakpoint "tàng hình" để sửa state
Bp_WRGSBASE(f"*{base + 0x1548}")
Bp_XBEGIN1(f"*{base + 0x155d}")
Bp_XBEGIN2(f"*{base + 0x1573}")
Bp_XTEST_RDGSBASE(f"*{base + 0x1582}")
Bp_XEND(f"*{base + 0x16bb}")

# Đặt Breakpoint DỪNG LẠI tại điểm so sánh Flag
gdb.Breakpoint(f"*{base + 0x16cb}")

print("Đã nạp xong kịch bản vượt rào TSX! Đang chạy tiếp...")
gdb.execute("continue")