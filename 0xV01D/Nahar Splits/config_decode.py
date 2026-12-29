chunk = [89,86,67,94,65,82,26,81,69,86,80,90,82,89,67,13,13]
print("".join(chr(c ^ 0x37) for c in chunk))