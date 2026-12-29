import capstone
with open('black_ledger', 'rb') as f:
    data = f.read()

md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
code = data[0xe00 : 0xe00 + 0x90]
for i in md.disasm(code, 0x400e00):
    print(f"{i.address:x}:\t{i.mnemonic}\t{i.op_str}")
