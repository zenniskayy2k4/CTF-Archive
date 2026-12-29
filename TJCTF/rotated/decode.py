with open('rotated', 'rb') as f:
    data = f.read()

# Subtract 29 from each byte and wrap around 256
decoded = bytearray([(b - 29) % 256 for b in data])

with open('decoded.elf', 'wb') as f:
    f.write(decoded)