import ctypes

flag = ''
for i in range(1000):
    path = f'./{i:03d}.dll'
    dll = ctypes.CDLL(path)
    dll.PrintFlag.restype = ctypes.c_char
    c = dll.PrintFlag()
    if c:
        flag += c.decode()

print("Recovered flag:", flag)