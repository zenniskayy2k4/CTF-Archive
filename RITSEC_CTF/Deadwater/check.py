targets = [
    0xf0c553137025afd6,
    0x376ddfc434d0f4d4,
    0x04f9bde7a77ae197,
    0x0a89e4c1254ba31b,
    0xb7c0f25b3f70d12b
]


keystream = [
    0x949a2b60045efc84, 
    0x4508aba543b495b1, 
    0x5b9489d4d50e92c8, 
    0x73d696a44d3bca78, 
    0xb7c0f25b4202a34a  
]

flag = b""
for i in range(5):
    res = targets[i] ^ keystream[i]
    flag += res.to_bytes(8, 'little')

print(flag.decode('ascii', errors='ignore'))