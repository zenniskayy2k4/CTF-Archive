import struct

valid_opcodes = {
    0x01, 0x02, 0x06, 0x08, 0x0C, 0x0D, 0x10, 0x15, 0x16, 0x17, 0x18, 0x19,
    0x1C, 0x1D, 0x1E, 0x21, 0x26, 0x27, 0x28, 0x2C, 0x2D, 0x2F, 0x30, 0x35,
    0x39, 0x3B, 0x3D, 0x3F, 0x40, 0x42, 0x45, 0x4A, 0x4B, 0x4E, 0x4F, 0x50,
    0x51, 0x53, 0x54, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5E
}

def extract_all_blocks(filename):
    try:
        with open(filename, "rb") as f:
            heap = f.read()
    except FileNotFoundError:
        return

    instruction_size = 16
    i = 0
    block_count = 0
    
    while i <= len(heap) - instruction_size:
        current_len = 0
        
        # Đếm số lệnh hợp lệ liên tiếp
        while i + current_len * instruction_size + 2 <= len(heap):
            offset = i + current_len * instruction_size
            opcode = struct.unpack('<H', heap[offset : offset + 2])[0]
            
            if opcode in valid_opcodes:
                current_len += 1
            else:
                break
        
        # Hạ mức trần xuống 15 lệnh để tóm cả các kịch bản ngắn
        if current_len >= 15: 
            block_count += 1
            print(f"[+] Found block {block_count} of {current_len} instructions in {filename} at offset {hex(i)}")
            bytecode = heap[i : i + current_len * instruction_size]
            out_name = f"{filename.split('.')[0]}_block_{block_count}.bin"
            with open(out_name, "wb") as f_out:
                f_out.write(bytecode)
            print(f"    -> Saved to '{out_name}'")
            i += current_len * instruction_size
        else:
            if current_len > 0:
                i += current_len * instruction_size
            else:
                i += 8

print("Scanning heaps for ALL valid bytecode blocks...")
extract_all_blocks("flag_heap_1.bin")
extract_all_blocks("flag_heap_2.bin")