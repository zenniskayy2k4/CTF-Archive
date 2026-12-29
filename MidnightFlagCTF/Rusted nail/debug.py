import os
import re
from pwn import *

context.log_level = 'info'
ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')

def patch_binary():
    log.info("Đang tiến hành phẫu thuật (Patch) file binary gốc...")
    if not os.path.exists('./rusted_nail'):
        log.error("Không tìm thấy file gốc './rusted_nail'. Đảm bảo tên file đúng!")
        return False
        
    with open('./rusted_nail', 'rb') as f:
        data = f.read()

    # 1. Bỏ qua TAINTED check (Anti-Debug lớp 1)
    original_tainted = b'\x84\xc0\x74\x12\x48\x81\xc4\x48\x10\x00\x00'
    patched_tainted = b'\x84\xc0\xeb\x12\x48\x81\xc4\x48\x10\x00\x00'
    if original_tainted in data:
        data = data.replace(original_tainted, patched_tainted)
        log.success("Đã vô hiệu hóa thành công cờ TAINTED.")

    # 2. Bơm Shellcode thao túng điểm số (Ghi đè lên đoạn check TracerPid)
    original_tracer = b'\x48\xbe\x54\x72\x61\x63\x65\x72\x50\x69\x66\x90\x0f\xb7\x7c\x04\x50\x4c\x8b\x44\x04\x48\x49\x31\xf0\x48\x81\xf7\x64\x3a\x00\x00\x4c\x09\xc7\x74\x12\x48\x8d\x3c\x02'
    
    # Shellcode 41 bytes: ÉP SCORES = 7, 103, 119, 103 -> JMP skip
    shellcode = b'\x49\x8b\x47\x08\xc7\x40\x30\x07\x00\x00\x00\xc7\x40\x68\x67\x00\x00\x00\xc7\x80\xa0\x00\x00\x00\x77\x00\x00\x00\xc7\x80\xd8\x00\x00\x00\x67\x00\x00\x00\xeb\x7a\x90'
    
    if original_tracer in data:
        data = data.replace(original_tracer, shellcode)
        log.success("Đã bơm thành công Shellcode thao túng điểm số!")

    with open('./rusted_nail_hacked', 'wb') as f:
        f.write(data)
    os.chmod('./rusted_nail_hacked', 0o755)
    return True

def main():
    if not patch_binary():
        return
    
    p = process('./rusted_nail_hacked')
    magic_password = b"ilhhqZqjpwkdh`kqZbdud"
    
    log.info("Đang gửi magic password...")
    p.sendlineafter(b"Enter player name: ", magic_password)
    p.sendlineafter(b"continue\xe2\x80\xa6", b"")

    for turn in range(80):
        try:
            prompt = p.recvuntil(b"Press Enter to continue", timeout=0.1)
            if b"Press Enter to continue" in prompt:
                p.sendline(b"")
        except: pass
        
        try:
            output = p.recvuntil(b"Choose card", timeout=2).decode('utf-8', errors='ignore')
            p.recvuntil(b":") 
        except: break
            
        clean_output = ansi_escape.sub('', output)
        if "HAND" in clean_output:
            valid_text = '\n'.join([line for line in clean_output.split("HAND")[1].split('\n') if '→' not in line])
        else:
            valid_text = clean_output
            
        choices = re.findall(r'\[\s*(\d+)\]([?!~ ])?\s*(\d+)\(\d+\)', valid_text)
        board_tops = []
        for i in range(1, 5):
            row_match = re.search(rf'\[{i}\].*?●.*?((?:\s*\d+\(\d+\))+)(?:\s*\d+b|\s*← FULL!)', clean_output)
            if row_match:
                cards = re.findall(r'(\d+)\(\d+\)', row_match.group(1))
                if cards: board_tops.append(int(cards[-1]))

        safe, risky, take, below = [], [], [], []
        for idx, status, val_str in choices:
            val = int(val_str)
            valid_tops = [t for t in board_tops if t < val]
            gap = val - max(valid_tops) if valid_tops else 999
            
            if status in [' ', '']: safe.append((idx, gap, val))
            elif status == '~': risky.append((idx, gap, val))
            elif status == '!': take.append((idx, gap, val))
            elif status == '?': below.append((idx, gap, val))
        
        safe.sort(key=lambda x: x[1])
        risky.sort(key=lambda x: x[1], reverse=True)
        below.sort(key=lambda x: x[2], reverse=True)
        take.sort(key=lambda x: x[2], reverse=True)
        
        choice = safe[0][0] if safe else (risky[0][0] if risky else (below[0][0] if below else (take[0][0] if take else choices[0][0])))
        p.sendline(choice.encode())

        try:
            extra_prompt = p.recvuntil(b"Choose row", timeout=0.2).decode('utf-8', errors='ignore')
            if "Choose row" in extra_prompt:
                p.recvuntil(b":")
                rows = re.findall(r'\[([1-4])\].*?(\d+)b', ansi_escape.sub('', extra_prompt))
                best_row = min(rows, key=lambda x: int(x[1]))[0] if rows else "1"
                p.sendline(best_row.encode())
        except: pass

    log.info("Bot đã cày xong 80 lượt! Đang đọc kết quả cuối cùng...")
    final_output = p.recvall(timeout=2).decode('utf-8', errors='ignore')
    print(final_output)

    if "mctf{" in final_output.lower():
        log.success("🎉 TÌM THẤY FLAG THÀNH CÔNG!")

if __name__ == "__main__":
    main()