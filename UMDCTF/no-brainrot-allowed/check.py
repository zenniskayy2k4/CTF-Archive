#!/usr/bin/env python3
import sys
from pwn import *

def solve():
    # Set up pwntools logging
    context.log_level = 'debug'
    
    # Challenge parameters
    e = 65537
    n = 89496838321330017124211425752928111009238414395285545597372895783391482460166014550795440784240669454038164776392492949832230406030665778241454645944939829559549747525412818621247626093163657213524408194055221128159991890855776297338418179985226639927931716465641085590302394062423554511419578835789906477703
    
    # We STRICTLY lock onto the largest possible hex length to avoid false positives 
    A = 0x67 * (16 ** 254)
    B = 0x68 * (16 ** 254) - 1
    
    ct = None
    p = None
    
    def connect_server():
        nonlocal p, ct
        if p is not None:
            try:
                p.close()
            except:
                pass
        print("[*] Connecting to server...")
        p = remote('challs.umdctf.io', 32767)
        
        # Extract CT only on the first connection
        p.recvuntil(b"Your flag: ")
        current_ct = int(p.recvline().strip())
        if ct is None:
            ct = current_ct
            print(f"[+] Encrypted flag (ct): {ct}")
        
        p.recvuntil(b"Your messages: ")

    connect_server()

    BATCH_SIZE = 10

    def query_batch(s_list):
        nonlocal p
        queries =[str((ct * pow(s, e, n)) % n) for s in s_list]
        payload = ",".join(queries).encode()
        
        while True:
            try:
                p.sendline(payload)
                results =[]
                for _ in s_list:
                    resp = p.recvuntil(b"\n\n", timeout=10)
                    if not resp:
                        raise EOFError("Timeout reading result")
                    results.append(b"BRAINROT" in resp)
                
                prompt = p.recvuntil(b"Your messages: ", timeout=10)
                if not prompt:
                    raise EOFError("Timeout reading prompt")
                return results
            except EOFError:
                print("[!] Connection lost or timed out. Reconnecting automatically...")
                connect_server()

    def update_intervals(intervals, s):
        new_intervals =[]
        for a, b in intervals:
            r_min = (a * s - B + n - 1) // n
            r_max = (b * s - A) // n
            for r in range(r_min, r_max + 1):
                a_new = max(a, (A + r * n + s - 1) // s)
                b_new = min(b, (B + r * n) // s)
                if a_new <= b_new:
                    new_intervals.append([a_new, b_new])
        
        # Merge overlapping intervals
        new_intervals.sort(key=lambda x: x[0])
        merged =[]
        for interval in new_intervals:
            if not merged:
                merged.append(interval)
            else:
                last = merged[-1]
                if interval[0] <= last[1] + 1:
                    last[1] = max(last[1], interval[1])
                else:
                    merged.append(interval)
        return merged

    def generate_s_for_2c(interval, s_prev):
        a, b = interval
        r = (a * s_prev - B + n - 1) // n
        if r < 1:
            r = 1
        while True:
            s_min = (A + r * n + b - 1) // b
            s_max = (B + r * n) // a
            for s in range(max(s_min, s_prev + 1), s_max + 1):
                yield s
            r += 1

    # -- Start Bleichenbacher Algorithm --
    s_start_2a = 2
    
    while True:
        intervals = [[0, n - 1]]
        print(f"[*] Starting Step 2a: Finding first multiplier from s={s_start_2a}...")
        s = s_start_2a
        s_found_2a = None
        while True:
            s_list = list(range(s, s + BATCH_SIZE))
            res = query_batch(s_list)
            for i, r_val in enumerate(res):
                if r_val:
                    s_cand = s_list[i]
                    if len(update_intervals([[0, n-1]], s_cand)) > 0:
                        s_found_2a = s_cand
                        break
            if s_found_2a is not None:
                break
            s += BATCH_SIZE
            if s > s_start_2a + 20000:
                print("[-] Could not find initial s. Restarting completely.")
                s_start_2a += 20000
                break
        
        if s_found_2a is None:
            continue
            
        # Prevent picking a false positive branch twice
        s_start_2a = s_found_2a + 1
        
        s = s_found_2a
        intervals = update_intervals(intervals, s)
        print(f"[+] Found first s = {s}, resulting in {len(intervals)} intervals.")
        
        step_count = 1
        restart_needed = False
        while True:
            if len(intervals) > 1:
                print(f"[*] Step 2b: Narrowing down from {len(intervals)} intervals...")
                s_search_start = s + 1
                s_curr = s_search_start
                s_found = None
                while True:
                    s_list = list(range(s_curr, s_curr + BATCH_SIZE))
                    res = query_batch(s_list)
                    for i, r_val in enumerate(res):
                        if r_val:
                            s_cand = s_list[i]
                            if len(update_intervals(intervals, s_cand)) > 0:
                                s_found = s_cand
                                break
                    if s_found is not None:
                        break
                    s_curr += BATCH_SIZE
                    
                    if s_curr - s_search_start > 20000:
                        print(f"[-] Step 2b hit a false-positive dead end! Restarting algorithm...")
                        restart_needed = True
                        break
                if restart_needed:
                    break
                s = s_found
            elif len(intervals) == 1:
                a, b = intervals[0]
                if a == b:
                    print(f"\n[!] SUCCESS! Found m = {a}")
                    flag = a.to_bytes((a.bit_length() + 7) // 8, 'big')
                    print(f"\n[★] FLAG: {flag.decode(errors='ignore')}\n")
                    return
                
                print(f"[*] Step 2c (iter {step_count}) - Interval delta: {b - a}")
                
                gen = generate_s_for_2c(intervals[0], s)
                s_found = None
                s_search_start = s
                batch =[]
                for s_cand in gen:
                    batch.append(s_cand)
                    if len(batch) == BATCH_SIZE:
                        res = query_batch(batch)
                        for i, r_val in enumerate(res):
                            if r_val:
                                cand = batch[i]
                                if len(update_intervals(intervals, cand)) > 0:
                                    s_found = cand
                                    break
                        if s_found is not None:
                            break
                        batch =[]
                        if s_cand - s_search_start > 100000:
                            print(f"[-] Step 2c hit a false-positive dead end! Restarting algorithm...")
                            restart_needed = True
                            break
                if restart_needed:
                    break
                s = s_found
            else:
                print("[-] Error: Intervals empty! Restarting algorithm...")
                restart_needed = True
                break
            
            intervals = update_intervals(intervals, s)
            step_count += 1

if __name__ == '__main__':
    solve()