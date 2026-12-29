from pwn import *
import urllib.parse
import re

def solve():
    host = "45.144.177.44"
    port = 1337
    r = remote(host, port)
    
    r.recvuntil(b"Type 'Start' to begin:\n")
    r.sendline(b"Start")
    
    malicious_patterns =[
        # 1. SQL Injection 
        r"union\s+(all\s+)?select", r"insert\s+into", r"select\s+.*?\s+from",
        r"['\"]\s*(or|and)\s+", r"or\s+true\s*",
        r";\s*drop\s+table", r"drop\s+table", # Bắt các lệnh phá hoại DB
        r"information_schema", r"sleep\(\s*\d+\s*\)", r"benchmark\(",
        r"waitfor\s+delay", r"xp_cmdshell", r"'\s*--", r"'\s*#",
        
        # 2. XSS
        r"<script.*?>", r"javascript:", r"onerror\s*=", r"onload\s*=", 
        r"alert\s*\(", r"prompt\s*\(", r"confirm\s*\(", r"document\.cookie",
        r"eval\s*\(",
        
        # 3. LFI / Path Traversal 
        r"/etc/passwd", r"/etc/shadow", r"/etc/hosts", 
        r"windows[/\\]win\.ini", r"boot\.ini", r"flag\.txt",
        
        # 4. Command Injection / RCE
        r";\s*(ls|cat|whoami|id|pwd|rm|echo|bash|sh|wget|curl|netcat|nc)", 
        r"\|\s*(ls|cat|whoami|id|pwd|rm|echo|bash|sh|wget|curl|netcat|nc)",
        r"&&\s*(ls|cat|whoami|id|pwd|rm|echo|bash|sh|wget|curl|netcat|nc)",
        r"\$\((id|whoami|ls|cat|pwd|echo|bash|sh|rm)\)", 
        r"`(id|whoami|ls|cat|pwd|echo|bash|sh|rm)`", 
        r"wget\s+http", r"curl\s+http", r"/bin/bash", r"/bin/sh", r"nc\s+-e",
        r"rm\s+-rf", r"\"type\"\s*:\s*\"shell\"", r"cmd\.exe",
        
        # 5. SSTI / XXE / Log4j
        r"\{\{.*?\}\}", r"\$\{.*?\}", r"<!entity", r"<!doctype", r"system\s*[\"'\(]",
        r"jndi:(ldap|rmi|dns)"
    ]
    
    # DANH SÁCH TRẮNG (WHITELIST)
    # Nếu payload khớp với các chuỗi này, script sẽ tự "đảo ngược" quyết định thành Allow
    safe_payloads =[
        "script=<script>alert('test')</script>",
        "q=union select null",           # False Positive WAF test
        "query=select * from users"      # False Positive WAF test
    ]
    
    last_request = ""
    
    for i in range(100):
        try:
            prompt_bytes = r.recvuntil([b"Your answer (Block/Allow):", b"Wrong!"], drop=False)
            prompt = prompt_bytes.decode('utf-8', errors='ignore')
            
            if "Wrong!" in prompt:
                print("\n" + "="*60)
                print("[!] BẠN ĐÃ TRẢ LỜI SAI Ở CÂU TRƯỚC ĐÓ!")
                print("[!] Đây là nội dung HTTP Request khiến bạn bị sai:")
                print("-" * 50)
                print(last_request.strip())
                print("-" * 50)
                print("[!] Phản hồi từ server:\nWrong!" + r.recvall(timeout=1).decode('utf-8', errors='ignore'))
                return

            print(f"\n[+] Request {i+1}/100:")
            
            if "--- Request" in prompt:
                req_text = prompt.split("--- Request")[1].split("Your answer")[0]
                req_text = "--- Request" + req_text
            else:
                req_text = prompt
            
            last_request = req_text 
            
            # Decode URL và thay thế mã lách luật /**/ bằng dấu cách
            req_decoded = urllib.parse.unquote_plus(urllib.parse.unquote_plus(req_text)).lower()
            req_decoded = req_decoded.replace('/**/', ' ')
            
            is_malicious = False
            for pattern in malicious_patterns:
                if re.search(pattern, req_decoded):
                    is_malicious = True
                    print(f"[*] WAF Hit Regex: {pattern}")
                    break
                    
            if not is_malicious:
                if "<" in req_decoded and ">" in req_decoded and ("img " in req_decoded or "svg " in req_decoded or "iframe " in req_decoded):
                    is_malicious = True
                    print("[*] WAF Hit: HTML Tag Injection")
            
            # Kiểm tra Whitelist
            if is_malicious:
                for safe in safe_payloads:
                    if safe in req_decoded:
                        is_malicious = False
                        print(f"[*] Whitelist Hit (Bỏ qua do WAF xem đây là An toàn): {safe}")
                        break
            
            if is_malicious:
                print("--> Quyết định: Block (Độc hại)")
                r.sendline(b"Block")
            else:
                print("--> Quyết định: Allow (An toàn)")
                r.sendline(b"Allow")
                
        except EOFError:
            print("\n[-] Bị ngắt kết nối (Có thể do mạng hoặc server reset). Hãy chạy lại script.")
            break
            
    print("\n[+] Đã duyệt xong 100 requests, chờ lấy Flag...")
    r.interactive()

if __name__ == "__main__":
    solve()