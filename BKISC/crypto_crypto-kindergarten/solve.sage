from pwn import *
import ast

# 1. Connect to the local proxy
io = remote('127.0.0.1', 1337) 

data = []
log.info("Gathering 75 equations...")
for i in range(74):
    # Wait for the menu prompt BEFORE sending
    io.recvuntil(b"Option: ")
    io.sendline(b"1")
    
    io.recvuntil(b"(p, r) = (")
    line = io.recvline().decode().strip().rstrip(')')
    p_str, r_str = line.split(", ")
    data.append((int(p_str), int(r_str)))

log.success("Data gathered. Running LLL...")

# 2. Prepare CRT coefficients
n = len(data)
P = 1
for p, rem in data:
    P *= p
    
C_primes = []
for p, rem in data:
    c = P // p
    d = pow(c, -1, p)
    C_primes.append(c * d)
    
S = sum(rem * c for (p, rem), c in zip(data, C_primes)) % P
W_vals = [2 * rem * c % P for (p, rem), c in zip(data, C_primes)]

# 3. Lattice Setup
K = 2**2049

M = Matrix(ZZ, n + 2, n + 1)
for i in range(n):
    M[i, i] = K
    M[i, n] = W_vals[i]
    
M[n, n] = P

for i in range(n):
    M[n + 1, i] = -K // 2
M[n + 1, n] = -S

# 4. Run LLL
reduced = M.LLL()

# 5. Extract Secret
secret_hex = ""
for row in reduced:
    if abs(row[0]) == K // 2:
        x_recovered = abs(row[-1])
        
        valid = True
        for p, rem in data:
            if (x_recovered % p != rem) and (x_recovered % p != (-rem % p)):
                valid = False
                break
        
        if valid:
            log.success("Secret Found!")
            secret_hex = hex(x_recovered)[2:].zfill(512)
            break

# 6. Submit Secret
if secret_hex:
    log.info(f"Submitting secret: {secret_hex[:32]}...")
    
    # Wait for the menu one last time
    io.recvuntil(b"Option: ")
    io.sendline(b"2")
    
    # Wait for the secret prompt
    io.recvuntil(b"What is the secret? ")
    io.sendline(secret_hex.encode())
    
    # Receive the result
    result = io.recvall(timeout=5).decode()
    print("\nServer Response:\n" + result)
else:
    log.error("Lattice failed to find the secret.")

io.close()