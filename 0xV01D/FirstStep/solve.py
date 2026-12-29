hex_str = "723a147273063915710e01720f711d16721d0116043f"
cipher = bytes.fromhex(hex_str)
key = 0x42

flag = "".join(chr(b ^ key) for b in cipher)
print(flag)