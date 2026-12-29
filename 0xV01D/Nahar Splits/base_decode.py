import zlib, base64
data = base64.b64decode("eJyzsirJS81NTyxK000tTkwCACthBZE=")
print(zlib.decompress(data).decode())