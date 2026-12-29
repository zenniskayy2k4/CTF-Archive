data = open("payload.bin", "rb").read()
flag = bytes(b ^ 0x42 for b in data)
print("Flag:", flag.decode('utf-8', errors='ignore'))