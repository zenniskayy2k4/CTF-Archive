#!/usr/bin/env python3
"""
extract_binary.py - Trích xuất data thô từ libruntime.so
Dùng khi solver.py --extract không tự tìm được địa chỉ đúng.

Cách dùng:
  python3 extract_binary.py libruntime.so
"""

import struct, sys

def parse_elf_segments(data):
    assert data[:4] == b'\x7fELF', "Not ELF!"
    e_phoff     = struct.unpack_from('<Q', data, 32)[0]
    e_phentsize = struct.unpack_from('<H', data, 54)[0]
    e_phnum     = struct.unpack_from('<H', data, 56)[0]
    
    segments = []
    for i in range(e_phnum):
        ph = e_phoff + i * e_phentsize
        p_type    = struct.unpack_from('<I', data, ph)[0]
        if p_type == 1:  # PT_LOAD
            p_offset = struct.unpack_from('<Q', data, ph + 8)[0]
            p_vaddr  = struct.unpack_from('<Q', data, ph + 16)[0]
            p_filesz = struct.unpack_from('<Q', data, ph + 32)[0]
            segments.append((p_vaddr, p_offset, p_filesz))
    return segments

def vaddr_to_offset(segments, vaddr, ghidra_base=0x100000):
    """
    Ghidra mặc định load .so với image base 0x100000.
    actual_vaddr = ghidra_vaddr - ghidra_base
    """
    actual = vaddr - ghidra_base
    for seg_vaddr, seg_foff, seg_size in segments:
        if seg_vaddr <= actual < seg_vaddr + seg_size:
            return seg_foff + (actual - seg_vaddr)
    # Thử không có ghidra_base
    for seg_vaddr, seg_foff, seg_size in segments:
        if seg_vaddr <= vaddr < seg_vaddr + seg_size:
            return seg_foff + (vaddr - seg_vaddr)
    return None

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} libruntime.so")
        sys.exit(1)
    
    with open(sys.argv[1], 'rb') as f:
        data = f.read()
    
    segs = parse_elf_segments(data)
    print(f"[+] LOAD segments:")
    for vaddr, foff, fsz in segs:
        print(f"    vaddr=0x{vaddr:016x}  foff=0x{foff:08x}  size=0x{fsz:08x}")
    
    # Địa chỉ Ghidra (image base = 0x100000)
    # Từ ghidra_dump.c:
    TARGETS = {
        'hkdf_salt_11':    (0x00106962, 11),
        'hkdf_info_5':     (0x0010696d,  5),
        'xor_const1_16':   (0x001050e0, 16),
        'xor_const2_16':   (0x00104fa0, 16),
        'stage2_blob':     (0x00106972, 0x3bd8),
        'flag_blob_91':    (0x0010a54a, 0x5b),
    }
    
    print(f"\n[+] Extracting chunks (Ghidra base=0x100000):")
    extracted = {}
    for name, (gaddr, size) in TARGETS.items():
        off = vaddr_to_offset(segs, gaddr)
        if off is None:
            print(f"    [-] {name} @ 0x{gaddr:x}: KHÔNG TÌM ĐƯỢC → thử manual")
            extracted[name] = None
        else:
            chunk = data[off : off+size]
            extracted[name] = (off, chunk)
            print(f"    [+] {name} @ file 0x{off:x}: {chunk[:24].hex()}")
    
    # Save flag blob và stage2 blob ra file để debug
    if extracted.get('stage2_blob') and extracted['stage2_blob'] is not None:
        _, blob = extracted['stage2_blob']
        with open('stage2_enc.bin', 'wb') as f:
            f.write(blob)
        print(f"\n[+] stage2_enc.bin saved ({len(blob)} bytes)")
    
    if extracted.get('flag_blob_91') and extracted['flag_blob_91'] is not None:
        _, blob = extracted['flag_blob_91']
        with open('flag_enc.bin', 'wb') as f:
            f.write(blob)
        print(f"[+] flag_enc.bin saved ({len(blob)} bytes)")
    
    # In ra các constant dạng Python để paste vào solver
    print("\n\n# ===== PASTE VÀO SOLVER.PY =====")
    for name in ['hkdf_salt_11', 'hkdf_info_5', 'xor_const1_16', 'xor_const2_16']:
        if extracted.get(name):
            _, chunk = extracted[name]
            print(f"{name.upper()} = bytes.fromhex('{chunk.hex()}')")
    
    print("\n# ================================\n")
    
    # Nếu extract thành công, thử decrypt flag với K2 cố định
    print("[*] Hint: Nếu stage2 luôn return 0, thì K2 = hash(32_zeros + 'ctx-final-a')")
    print("[*] Xem solver.py --k2 để tính các candidate K2")
    
    # MANUAL OVERRIDE: nếu tự tìm offset thủ công trong hex editor
    print("\n[!] Nếu không auto-detect được, dùng xxd/hexdump + offset thủ công:")
    print(f"    File size = {len(data)} bytes")
    
    # Tìm magic bytes của blob (magic = 0x314d3052 = R0M1 / 0x324d3052 = R0M2)
    rom1 = struct.pack('<I', 0x314d3052)
    rom2 = struct.pack('<I', 0x324d3052)
    
    for magic, label in [(rom1, 'ROM1=stage2'), (rom2, 'ROM2=flag')]:
        positions = []
        pos = 0
        while True:
            idx = data.find(magic, pos)
            if idx == -1: break
            positions.append(idx)
            pos = idx + 1
        if positions:
            print(f"\n    Magic {magic.hex()} ({label}) found at file offsets: {[hex(p) for p in positions]}")
            for p in positions:
                print(f"    → raw bytes: {data[p:p+32].hex()}")

if __name__ == '__main__':
    main()