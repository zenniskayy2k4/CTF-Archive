from pathlib import Path
import struct
import sys

target = sys.argv[1]

targets = {
    "T2": (0x237D0, 0x8145),
    "T3": (0x2B920, 0x78BC),
    "T4": (0x331E0, 0x7B2B),
    "T5": (0x3AD10, 0x70F8),
    "T6": (0x41E10, 0x71D5),
    "T7": (0x48FF0, 0x7294),
    "T8": (0x50290, 0x8331),
    "T9": (0x585D0, 0x778A),
}

taddr, tsize = targets[target]

data = bytearray(Path("chall").read_bytes())

# skip print_prompt call at main+0x37
for off in range(0x1777, 0x177C):
    data[off] = 0x90

# skip length calculation/check: jump from 0x17bb to 0x180b
data[0x17BB:0x17BD] = bytes([0xEB, 0x4E])

# Patch main_X0 compare target:
# 0x181f: lea rsi, [rip + disp32], next RIP = 0x1826
new_disp = taddr - 0x1826
data[0x181F:0x1826] = b"\x48\x8d\x35" + struct.pack("<i", new_disp)

# 0x1826: mov edx, size
data[0x1826] = 0xBA
data[0x1827:0x182B] = struct.pack("<I", tsize)

# After compare call at 0x182b, return compare result directly from main.
# test eax,eax; setne al; movzx eax,al; leave; ret
patch = bytes.fromhex("85 c0 0f 95 c0 0f b6 c0 c9 c3")
data[0x1830:0x1830 + len(patch)] = patch

out = f"oracle_{target}"
Path(out).write_bytes(data)
Path(out).chmod(0o755)
print(f"[+] wrote {out}")