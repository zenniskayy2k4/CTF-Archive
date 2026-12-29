import socket

host = "10.48.186.92"
port = 1337
known_plaintext_prefix = b"THM{t" 

def solve():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect((host, port))
        
        # Read until the prompt appears to clear the buffer
        received_data = ""
        while "What is the encryption key?" not in received_data:
            chunk = s.recv(4096).decode()
            if not chunk: break
            received_data += chunk
            
        print("--- Server Output ---")
        print(received_data.strip())
        print("---------------------")

        # Extract hex string from the first line
        lines = received_data.split("\n")
        hex_line = [l for l in lines if "flag 1:" in l][0]
        hex_str = hex_line.split(": ")[1].strip()
        ciphertext = bytes.fromhex(hex_str)
        
        # 1. Recover the 5-character key using the known prefix "THM{t"
        # Formula: Key = Ciphertext XOR Plaintext
        key = ""
        for i in range(5):
            key += chr(ciphertext[i] ^ known_plaintext_prefix[i])
        print(f"[*] Recovered Key: {key}")
        
        # 2. Decrypt Flag 1 (The hex string itself contains a flag)
        # The key repeats every 5 characters
        flag1 = ""
        for i in range(len(ciphertext)):
            flag1 += chr(ciphertext[i] ^ ord(key[i % 5]))
        print(f"[*] Flag 1: {flag1}")
        
        # 3. Send the key to get Flag 2
        s.sendall((key + "\n").encode())
        
        # Read the actual response containing Flag 2
        final_response = s.recv(4096).decode()
        print(f"[*] Flag 2 Result: {final_response.strip()}")
        
    except Exception as e:
        print(f"[!] Error: {e}")
    finally:
        s.close()

if __name__ == "__main__":
    solve()
