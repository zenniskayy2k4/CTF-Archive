import asyncio
import websockets
import socket

# Đường dẫn GZCTF cấp cho bạn
WSS_URL = "wss://ctf.bkisc.com/api/proxy/019e0ab7-c41b-7ed4-a229-23ae2b1d91e3"
LOCAL_PORT = 1337

async def handle_client(reader, writer):
    print("[+] Client connected to local proxy")
    try:
        async with websockets.connect(WSS_URL) as ws:
            print("[+] Connected to GZCTF WSS Proxy")
            
            # Forward data từ WSS về Pwntools
            async def ws_to_tcp():
                try:
                    while True:
                        data = await ws.recv()
                        writer.write(data)
                        await writer.drain()
                except websockets.exceptions.ConnectionClosed:
                    pass

            # Forward data từ Pwntools lên WSS
            async def tcp_to_ws():
                try:
                    while True:
                        data = await reader.read(4096)
                        if not data:
                            break
                        await ws.send(data)
                except Exception as e:
                    pass

            # Chạy song song 2 quá trình forward
            await asyncio.gather(ws_to_tcp(), tcp_to_ws())
    except Exception as e:
        print(f"[-] Error: {e}")
    finally:
        writer.close()
        print("[-] Connection closed")

async def main():
    server = await asyncio.start_server(handle_client, '127.0.0.1', LOCAL_PORT)
    print(f"[*] Proxy running on 127.0.0.1:{LOCAL_PORT}")
    async with server:
        await server.serve_forever()

if __name__ == '__main__':
    asyncio.run(main())