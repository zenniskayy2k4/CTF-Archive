import socket
import time

route = (
    "DDSSDDDDSSDDSSSSDDSSSSAAAAWWAAAAAAAAWWWWAAAAWWWWDDWWAA"
    "WWWWWWAAWWWWDDDDDDWWWWAAAAAAAAWWAAAASSSSSSAAAASSSSDDSSSS"
    "DDSSDDSSSSDDSSSSAASSAAAAAAAAWWAASSAAAAWWWWWWDDWWWWDDWWWWDDWWWWWW"
)

def recv_some(s):
    try:
        print(s.recv(4096).decode(errors="ignore"))
    except Exception:
        pass

with socket.create_connection(("127.0.0.1", 4444)) as s:
    s.settimeout(1)
    recv_some(s)

    time.sleep(2)

    for ch in route.lower():
        s.sendall(f"sendkey {ch}\n".encode())
        time.sleep(0.06)

    time.sleep(1)
    s.sendall(b"screendump stage1.ppm\n")
    time.sleep(0.5)
    print("[+] dumped stage1.ppm")

    # clue: Re:Boot 2 / But is that all?
    s.sendall(b"system_reset\n")
    time.sleep(2)

    s.sendall(b"screendump after_reset.ppm\n")
    time.sleep(0.5)
    print("[+] dumped after_reset.ppm")