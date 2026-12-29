from pwn import *
e = ELF('./Ration_Kiosk')
for s,a in e.symbols.items():
    if 0x4000<a<0x500000 and not s.startswith('_'):
        print(s, hex(a), hex(u64(e.read(a,8))))