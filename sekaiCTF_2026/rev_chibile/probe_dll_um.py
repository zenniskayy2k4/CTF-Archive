import ctypes
import hmac
import hashlib
from pathlib import Path

GATE_KEY = bytes.fromhex("81928d9335c6452d2588b681d6ef98075a79b38684840fac5198c40e4842c0de")


def main():
    dll_path = str(Path("eac_nocrt.dll").resolve())
    dll = ctypes.WinDLL(dll_path)

    get_proc = ctypes.windll.kernel32.GetProcAddress
    get_proc.argtypes = (ctypes.c_void_p, ctypes.c_void_p)
    get_proc.restype = ctypes.c_void_p

    fn_addr = get_proc(dll._handle, ctypes.c_void_p(1))
    if not fn_addr:
        raise SystemExit("GetProcAddress ordinal 1 failed")

    fn_t = ctypes.WINFUNCTYPE(ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
    fn = fn_t(fn_addr)

    room = hmac.new(GATE_KEY, b"secret-room", hashlib.sha256).digest()
    nonce = bytes(16)
    out = ctypes.create_string_buffer(32)

    host = ctypes.create_string_buffer(80)
    print("init", fn(0, None, None, None))
    print("seed7", hex(fn(7, ctypes.c_void_p(0x1122334455667788), None, None)))
    print("host3", fn(3, host, ctypes.c_void_p(len(host)), None), host.value)
    print("um", fn(10, ctypes.c_char_p(room), ctypes.c_char_p(nonce), out))
    print("out", out.raw.hex())


if __name__ == "__main__":
    main()
