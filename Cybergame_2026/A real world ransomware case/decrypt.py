#!/usr/bin/env python3
"""
SK-CERT CTF - Real World Ransomware Challenge Solver
=====================================================
Root cause: File bị mã hóa 2 lần (ransomware chạy 2 lần).
Decryptor chỉ xử lý lớp ngoài, truncate file xóa mất metadata lớp trong.

Yêu cầu:
  pip install pycryptodome

Cách dùng:
  python3 solve.py <encrypted_file.attacker> <dec_binary> <output_file>

Ví dụ:
  python3 solve.py most_important_company_data_pdf.attacker dump_1.bin recovered.pdf
"""

import sys
import os
import struct
import subprocess
import tempfile
import shutil
from pathlib import Path

try:
    from Crypto.PublicKey import RSA
    from Crypto.Cipher import PKCS1_v1_5
except ImportError:
    print("ERROR: pycryptodome not installed. Run: pip install pycryptodome")
    sys.exit(1)


# ─────────────────────────────────────────────────────────────────────────────
# Bước 1: Trích RSA private key từ decryptor binary
# ─────────────────────────────────────────────────────────────────────────────

def extract_rsa_key(dec_binary_path: str) -> RSA.RsaKey:
    """
    RSA-4096 private key được nhúng dưới dạng hex string trong .rodata
    tại VA 0x408d60 → file offset 0x8d60 của dump_1.bin.
    """
    with open(dec_binary_path, 'rb') as f:
        data = f.read()

    # Tìm offset của RSA key hex string
    KEY_OFFSET = 0x8d60
    hex_chars = set(b'0123456789abcdefABCDEF')
    pos = KEY_OFFSET
    while pos < len(data) and data[pos] in hex_chars:
        pos += 1

    hex_str = data[KEY_OFFSET:pos].decode('ascii')
    key_der = bytes.fromhex(hex_str)

    rsa_key = RSA.import_key(key_der)
    print(f"[+] RSA key loaded: {rsa_key.size_in_bits()}-bit, "
          f"has_private={rsa_key.has_private()}")
    return rsa_key


# ─────────────────────────────────────────────────────────────────────────────
# Bước 2: Parse metadata block từ cuối file
# ─────────────────────────────────────────────────────────────────────────────

METADATA_SIZE = 0x418   # 1048 bytes
MAGIC_VALUE   = -0x1041ffffffff5222  # dấu hiệu nhận dạng block hợp lệ

def parse_metadata(meta: bytes) -> dict | None:
    """
    Cấu trúc metadata (0x418 bytes, đọc từ cuối file):
      [0x000]  4 bytes  : padding
      [0x004]  4 bytes  : fraction (uint32) - tỉ lệ chunk được mã hóa
      [0x008]  8 bytes  : data_size (int64)  - kích thước data gốc
      [0x010]  512 bytes: RSA-encrypted ChaCha20 key (32 bytes -> 512 bytes)
      [0x210]  512 bytes: RSA-encrypted ChaCha20 nonce (8 bytes -> 512 bytes)
      [0x410]  8 bytes  : magic signature
    """
    if len(meta) != METADATA_SIZE:
        return None

    magic = struct.unpack_from('<q', meta, 0x410)[0]
    if magic != MAGIC_VALUE:
        return None

    return {
        'fraction' : struct.unpack_from('<I', meta, 0x004)[0],
        'data_size': struct.unpack_from('<q', meta, 0x008)[0],
        'enc_key'  : meta[0x010:0x210],   # 512 bytes
        'enc_nonce': meta[0x210:0x410],   # 512 bytes
    }


def find_encryption_layers(filepath: str, rsa_key: RSA.RsaKey) -> list[dict]:
    """
    Quét từ cuối file vào để tìm tất cả metadata block hợp lệ.
    Mỗi lần ransomware chạy nó append 1 block → double-encrypted = 2 blocks.
    """
    cipher = PKCS1_v1_5.new(rsa_key)
    layers = []

    with open(filepath, 'rb') as f:
        f.seek(0, 2)
        file_size = f.tell()

        offset = file_size
        while offset >= METADATA_SIZE:
            offset -= METADATA_SIZE
            f.seek(offset)
            meta = f.read(METADATA_SIZE)
            parsed = parse_metadata(meta)
            if parsed is None:
                break   # không còn metadata nữa

            # RSA decrypt key và nonce
            key   = cipher.decrypt(parsed['enc_key'],   None)
            nonce = cipher.decrypt(parsed['enc_nonce'], None)

            if key is None or nonce is None:
                print(f"  [!] Layer at -{(file_size - offset)}: RSA decrypt failed")
                break

            layers.append({
                'fraction' : parsed['fraction'],
                'data_size': parsed['data_size'],
                'key'      : key,
                'nonce'    : nonce,
                'meta_raw' : meta,
            })
            print(f"[+] Layer found: fraction={parsed['fraction']}, "
                  f"data_size={parsed['data_size']}, "
                  f"key={key.hex()[:16]}..., nonce={nonce.hex()}")

    # Thứ tự: layers[0] = outer (mã hóa sau), layers[-1] = inner (mã hóa trước)
    return layers


# ─────────────────────────────────────────────────────────────────────────────
# Bước 3: Chạy decryptor binary để decrypt từng layer
# ─────────────────────────────────────────────────────────────────────────────

def setup_libs(dec_binary_path: str) -> str:
    """
    Binary 'dec' cần libcrypto.so.1.0.2, libssl.so.1.0.2, v.v.
    Các lib này được nhúng trong 'decoder' (outer ELF) và được extract vào
    /tmp/snap-private-dbg/ khi decoder chạy.
    Ở đây giả sử dump_2..5.bin đã được extract sẵn, hoặc decoder đã chạy rồi.
    """
    lib_dir = '/tmp/snap-private-dbg'

    # Warning: Bước này cực kỳ nguy hiểm nếu bạn không chắc chắn về nguồn gốc của decoder binary.
    # # Nếu thư viện chưa có, thử chạy decoder để extract
    # if not os.path.exists(os.path.join(lib_dir, 'libcrypto.so.1.0.2')):
    #     decoder_path = Path(dec_binary_path).parent / 'decoder'
    #     if decoder_path.exists():
    #         print(f"[*] Extracting libs by running decoder once...")
    #         subprocess.run([str(decoder_path), '--help'],
    #                        capture_output=True, timeout=5)

    # Kiểm tra lại
    lib_file = os.path.join(lib_dir, 'libcrypto.so.1.0.2')
    if not os.path.exists(lib_file):
        print(f"[!] Warning: {lib_file} not found. Trying without custom LD_LIBRARY_PATH.")
        return ''

    # Đảm bảo dec binary có mặt
    dec_in_dir = os.path.join(lib_dir, 'dec')
    if not os.path.exists(dec_in_dir):
        shutil.copy(dec_binary_path, dec_in_dir)
        os.chmod(dec_in_dir, 0o755)

    return lib_dir


def decrypt_one_layer(data: bytes, layer: dict, dec_binary: str,
                      lib_dir: str, tmpdir: str, layer_num: int,
                      rsa_key: RSA.RsaKey) -> bytes:
    """
    Dùng binary 'dec' để decrypt một layer.
    Quy trình:
      1. RSA-encrypt lại key/nonce bằng public key (binary dùng private key để decrypt)
      2. Build metadata block giả, ghép vào cuối data
      3. Chạy dec binary → nó decrypt và truncate về data_size
      4. Đọc kết quả
    """
    rsa_pub = PKCS1_v1_5.new(rsa_key.publickey())

    enc_key   = rsa_pub.encrypt(layer['key'])
    enc_nonce = rsa_pub.encrypt(layer['nonce'])

    magic = struct.pack('<q', MAGIC_VALUE)
    meta  = (b'\x00' * 4
             + struct.pack('<I', layer['fraction'])
             + struct.pack('<q', layer['data_size'])
             + enc_key + enc_nonce + magic)
    assert len(meta) == METADATA_SIZE

    # Ghi file .attacker
    attacker_file = os.path.join(tmpdir, f'layer{layer_num}.attacker')
    with open(attacker_file, 'wb') as f:
        f.write(data)
        f.write(meta)

    print(f"[*] Decrypting layer {layer_num} "
          f"(fraction={layer['fraction']}, {len(data)} bytes)...")

    env = {**os.environ, 'LD_LIBRARY_PATH': lib_dir} if lib_dir else os.environ.copy()
    result = subprocess.run(
        [os.path.join(lib_dir, 'dec') if lib_dir else dec_binary, '-p', attacker_file],
        env=env, capture_output=True, timeout=300
    )

    stdout = result.stdout.decode(errors='replace')
    stderr = result.stderr.decode(errors='replace')
    if stdout.strip():
        print(f"    dec stdout: {stdout.strip()}")
    if stderr.strip():
        print(f"    dec stderr: {stderr.strip()}")

    # Kết quả: dec xóa extension .attacker và truncate về data_size
    result_file = os.path.join(tmpdir, f'layer{layer_num}')
    if not os.path.exists(result_file):
        raise RuntimeError(f"Decryptor did not produce output file: {result_file}")

    with open(result_file, 'rb') as f:
        decrypted = f.read()

    print(f"[+] Layer {layer_num} decrypted: {len(decrypted)} bytes")
    return decrypted


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def solve(encrypted_file: str, dec_binary: str, output_file: str):
    print("=" * 60)
    print("SK-CERT Ransomware Challenge Solver")
    print("=" * 60)

    # 1. Load RSA key
    rsa_key = extract_rsa_key(dec_binary)

    # 2. Tìm tất cả metadata layers
    print("\n[*] Scanning for encryption layers...")
    layers = find_encryption_layers(encrypted_file, rsa_key)

    if not layers:
        print("[-] No valid metadata layers found!")
        sys.exit(1)

    print(f"\n[*] Found {len(layers)} encryption layer(s)")
    if len(layers) == 1:
        print("    (Standard single encryption - normal case)")
    else:
        print(f"    (Double encryption detected - THIS is why decryptor fails!)")
        print(f"    The official decryptor only processes the outer layer,")
        print(f"    then truncates the file, destroying inner layer metadata.")

    # 3. Setup libs
    lib_dir = setup_libs(dec_binary)

    # 4. Decrypt từng layer từ ngoài vào trong
    with tempfile.TemporaryDirectory() as tmpdir:
        # Đọc data (không có metadata)
        with open(encrypted_file, 'rb') as f:
            data = f.read(layers[0]['data_size'])

        print(f"\n[*] Starting decryption ({len(layers)} passes)...")

        for i, layer in enumerate(layers):
            data = decrypt_one_layer(data, layer, dec_binary, lib_dir, tmpdir, i + 1, rsa_key)

    # 5. Ghi output
    with open(output_file, 'wb') as f:
        f.write(data)

    print(f"\n[+] Done! Output: {output_file} ({len(data):,} bytes)")

    # Kiểm tra file type
    magic_bytes = data[:4]
    if magic_bytes == b'%PDF':
        print(f"[+] File type: PDF ✓")
    elif magic_bytes[:2] == b'PK':
        print(f"[+] File type: ZIP/DOCX/XLSX")
    elif magic_bytes[:4] == b'\x89PNG':
        print(f"[+] File type: PNG image")
    else:
        print(f"[+] File magic: {magic_bytes.hex()} ({magic_bytes})")


if __name__ == '__main__':
    if len(sys.argv) != 4:
        print(f"Usage: python3 {sys.argv[0]} <encrypted.attacker> <dec_binary> <output>")
        print(f"Example: python3 {sys.argv[0]} most_important_company_data_pdf.attacker dump_1.bin recovered.pdf")
        sys.exit(1)

    solve(sys.argv[1], sys.argv[2], sys.argv[3])