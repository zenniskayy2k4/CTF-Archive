import os

mem = currentProgram.getMemory()
addrFactory = currentProgram.getAddressFactory()

# Địa chỉ bắt đầu của mảng Bytecode
start_addr = addrFactory.getAddress("00104070")
length = 911 * 3 # 911 vòng lặp * 3 bytes

# Lấy đường dẫn thư mục chứa file gốc
fpath = currentProgram.getExecutablePath()
out_dir = os.path.dirname(fpath)
out_file = os.path.join(out_dir, "vm_bytecode.bin")

# Đọc bộ nhớ và ghi ra file
b = bytearray(length)
mem.getBytes(start_addr, b)

with open(out_file, "wb") as f:
    f.write(b)

print("Da dump thanh cong {} bytes ra file: {}".format(length, out_file))