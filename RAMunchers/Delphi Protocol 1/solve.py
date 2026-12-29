from pwn import *
from Crypto.Util.Padding import unpad
import concurrent.futures

HOST = "10.42.77.10"
PORT = 1337

pt_guesses = list(range(32, 127)) + list(range(1, 17))
pt_guesses += [x for x in range(256) if x not in pt_guesses]

def decrypt_block(block_num, prev_block, curr_block):
    r = remote(HOST, PORT, level='error')
    r.recvuntil(b"$ ")
    
    intermediate = bytearray(16)
    decrypted_block = bytearray(16)
    
    for i in range(15, -1, -1):
        pad_val = 16 - i
        fake_iv = bytearray(16)
        
        for j in range(15, i, -1):
            fake_iv[j] = intermediate[j] ^ pad_val
            
        for pt_guess in pt_guesses:
            fake_iv[i] = prev_block[i] ^ pt_guess ^ pad_val
            
            r.sendline(f"DECRYPT {fake_iv.hex()} {curr_block.hex()}".encode())
            res = r.recvuntil(b"$ ")
            
            if b"OK" in res:
                if i == 15:
                    fake_iv[14] ^= 0x01
                    r.sendline(f"DECRYPT {fake_iv.hex()} {curr_block.hex()}".encode())
                    res_verify = r.recvuntil(b"$ ")
                    fake_iv[14] ^= 0x01
                    if b"ERROR" in res_verify:
                        continue
                        
                intermediate[i] = fake_iv[i] ^ pad_val
                decrypted_block[i] = intermediate[i] ^ prev_block[i]
                break
                
    r.close()
    log.info(f"Finished Block {block_num:02}: {decrypted_block}")
    return block_num, decrypted_block

def main():    
    io = remote(HOST, PORT)
    io.recvuntil(b"token : ")
    token_hex = io.recvline().strip().decode()
    io.recvuntil(b"iv    : ")
    iv_hex = io.recvline().strip().decode()
    io.close()
    
    log.success(f"IV: {iv_hex}")
    log.success(f"Token: {token_hex}")
    
    iv = bytes.fromhex(iv_hex)
    token = bytes.fromhex(token_hex)
    blocks = [iv] + [token[i:i+16] for i in range(0, len(token), 16)]
    
    results = [None] * (len(blocks) - 1)
    
    log.info(f"Starting decryption of ({len(blocks)-1} blocks)...")
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = []
        for i in range(1, len(blocks)):
            futures.append(
                executor.submit(decrypt_block, i, blocks[i-1], blocks[i])
            )
            
        for future in concurrent.futures.as_completed(futures):
            block_num, decrypted_block = future.result()
            results[block_num - 1] = decrypted_block
            
    plaintext = b"".join(results)
    
    try:
        flag = unpad(plaintext, 16).decode()
        log.success(f"RESULT:\n\n{flag}\n")
    except Exception as e:
        log.warning(f"\nRaw Text:\n{plaintext}")

if __name__ == "__main__":
    main()