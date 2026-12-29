#!/usr/bin/env python3
"""
SNAFU MiTM paylod
- Developped 05/05/2126
- Objective : Autodelete the drones dispatched to attack the industrial district
- Status : Not yet working
- Description : This script is to be deployed in a MiTM settings and tampers the drone control orders.
"""

import socket

HOST = "IP"
PORT = 4242

def send_prefixed(sock: socket.socket, data: bytes) -> None:
    sock.sendall(len(data).to_bytes(4, "big") + data)


def recv_prefixed(sock: socket.socket) -> bytes:
    length = int.from_bytes(_recv_exact(sock, 4), "big")
    return _recv_exact(sock, length)

def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed prematurely.")
        buf += chunk
    return buf

def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.connect((HOST, PORT))
        print(f"[CLIENT] Connected to {HOST}:{PORT}")

        value_to_return = recv_prefixed(sock)

        print(f"[CLIENT] Received {len(value_to_return)} bytes:")
        # Print the received data
        for i in range(4, len(value_to_return), 16):
            chunk = value_to_return[i:i+16]
            print(f"  {i:04x}  {chunk.hex(' ').upper()}")

        send_prefixed(sock, value_to_return)
        print(f"\n[CLIENT] Echoed {len(value_to_return)} bytes back to server.\n")

        # Wait for the tampering verdict
        received_data = True
        while received_data :
            text=sock.recv(1000000)
            received_data = text != b''
            print(text.decode("utf-8") + '\n')

if __name__ == "__main__":
    main()