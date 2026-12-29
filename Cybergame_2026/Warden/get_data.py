# get_data.py
import sys

# Mở file warden ở chế độ đọc nhị phân (Read Binary - 'rb')
try:
    with open('warden', 'rb') as f:
        data = f.read()
except FileNotFoundError:
    print("[-] Không tìm thấy file 'warden'. Hãy đảm bảo file nằm cùng thư mục.")
    sys.exit(1)

# Địa chỉ 0x001011b5 trong Ghidra tương đương với file offset 0x11b5
offset1 = 0x11b5
offset2 = 0x11ed

print("\n[*] --- MẢNG 1 (56 BYTES) ---")
cipher1 = data[offset1 : offset1 + 56]
# In ra dạng mảng [0x.., 0x..] để copy thẳng vào script JavaScript
print("[" + ", ".join([f"0x{b:02x}" for b in cipher1]) + "]")

print("\n[*] --- MẢNG 2 (27 BYTES) ---")
cipher2 = data[offset2 : offset2 + 27]
print("[" + ", ".join([f"0x{b:02x}" for b in cipher2]) + "]")