import gdb

def count_instructions(username, key):
    gdb.execute('file ./mov')
    # Tắt xác nhận và thông báo rác
    gdb.execute('set confirm off')
    gdb.execute('set pagination off')
    
    # Chạy chương trình và gửi input
    # Lưu ý: Với Movfuscator, chương trình có thể crash, ta đếm đến khi nó dừng
    gdb.execute(f'run <<< $"{username}\\n{key}"', to_string=True)
    
    count = 0
    while True:
        try:
            # stepi (si) để thực hiện đúng 1 lệnh máy
            gdb.execute('si', to_string=True)
            count += 1
            # Giới hạn để tránh vòng lặp vô tận nếu logic Movfuscator quá dài
            if count > 1000000: break 
        except gdb.error:
            break
            
    return count

# Test thử ký tự đầu
username = "VortexVoyager"
for c in "0123456789abcdef":
    instr_count = count_instructions(username, c)
    print(f"Key start with '{c}': {instr_count} instructions")