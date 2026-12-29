from pathlib import Path

inp = Path("chall")
out = Path("chall_fast")

data = bytearray(inp.read_bytes())

# compare_hand_png_i32:
# sau memcmp fail tại 0x16e53, bỏ qua đoạn decode fallback.
# Patch thành:
#   xor r15d, r15d
#   jmp 0x170a3
addr = 0x16e53
dst = 0x170a3
rel = dst - (addr + 8)

patch = b"\x45\x31\xff\xe9" + rel.to_bytes(4, "little", signed=True)
data[addr:addr + len(patch)] = patch

out.write_bytes(data)
out.chmod(0o755)

print("[+] wrote chall_fast")
print("[+] patch:", patch.hex())