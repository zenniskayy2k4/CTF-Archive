import re

with open('black_ledger', 'rb') as f:
    data = f.read()

# Find all printable strings of length >= 16
strings = re.findall(b'[%s]{16,32}' % b''.join([bytes([i]) for i in range(32, 127)]), data)

for s in strings:
    print(s.decode('ascii'))
