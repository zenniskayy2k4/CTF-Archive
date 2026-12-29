from pwn import *
import math
import statistics
import random
import os
import numpy as np

# Set more moderate logging
context.log_level = 'info'

# Start the challenge process
p = process(['python', 'd:/Code_dao/CTF/HCMUS-CTF 2025/BPCasino - Zenpen/chall.py'])

def analyze_bytes(data_bytes):
    """
    Enhanced analysis to distinguish between ciphertext and random bytes
    """
    # Calculate byte histogram
    histogram = [0] * 256
    for b in data_bytes:
        histogram[b] += 1
    
    # Calculate entropy (random bytes typically have higher entropy)
    entropy = 0
    for count in histogram:
        if count > 0:
            prob = count / len(data_bytes)
            entropy -= prob * math.log2(prob)
    
    # Calculate standard deviation of byte distribution
    non_zero_counts = [count for count in histogram if count > 0]
    if non_zero_counts:
        std_dev = statistics.stdev(non_zero_counts)
    else:
        std_dev = 0
    
    # Count unique bytes and their ratio
    unique_bytes = sum(1 for count in histogram if count > 0)
    unique_ratio = unique_bytes / len(data_bytes)
    
    # Calculate frequency variance (random bytes have more uniform distribution)
    freq_variance = 0
    if unique_bytes > 0:
        mean_freq = len(data_bytes) / unique_bytes
        freq_variance = sum((count - mean_freq)**2 for count in histogram if count > 0) / unique_bytes
    
    # Analyze runs (consecutive identical bytes) - random data has fewer long runs
    runs = []
    current_run = 1
    for i in range(1, len(data_bytes)):
        if data_bytes[i] == data_bytes[i-1]:
            current_run += 1
        else:
            runs.append(current_run)
            current_run = 1
    runs.append(current_run)
    
    max_run = max(runs) if runs else 0
    avg_run = sum(runs) / len(runs) if runs else 0
    
    # Analyze block patterns
    block_patterns = 0
    if len(data_bytes) >= 32:
        blocks = [data_bytes[i:i+16] for i in range(0, len(data_bytes), 16)]
        for i in range(len(blocks)-1):
            for j in range(i+1, len(blocks)):
                # Count repeating byte positions
                pattern_matches = sum(1 for a, b in zip(blocks[i], blocks[j]) if a == b)
                if pattern_matches > 4:  # If more than 1/4 of bytes match
                    block_patterns += 1
    
    print(f"Analysis: entropy={entropy:.4f}, unique_ratio={unique_ratio:.4f}, " 
          f"std_dev={std_dev:.4f}, freq_var={freq_variance:.4f}, "
          f"max_run={max_run}, avg_run={avg_run:.2f}, patterns={block_patterns}")
    
    # Based on first failure, we need to adjust our criteria
    # The first random sample had low entropy (4.875) but high unique ratio (0.9375)
    
    # This complex decision logic combines multiple factors:
    if entropy < 7.0:  # Low entropy usually indicates structure
        if unique_ratio > 0.85 and std_dev < 0.5 and freq_variance < 0.1:
            # But if other randomness indicators are strong, it might be random bytes
            # with an unusually low entropy
            return 0  # Guess random bytes
        else:
            return 1  # Guess ciphertext
    else:  # High entropy usually indicates randomness
        if block_patterns > 2 or max_run > 3:
            # But if we detect patterns or runs, it might be ciphertext
            # with unusually high entropy
            return 1  # Guess ciphertext
        else:
            return 0  # Guess random bytes

# Generate diverse plaintexts to help with detection
plaintexts = []
for i in range(3*37):
    if i % 5 == 0:
        # All same byte
        pt = bytes([i % 256] * 16)
    elif i % 5 == 1:
        # Sequential pattern
        pt = bytes([(i + j) % 256 for j in range(16)])
    elif i % 5 == 2:
        # Alternating pattern
        pt = bytes([i % 256, (i+1) % 256] * 8)
    elif i % 5 == 3:
        # Repeated 4-byte pattern
        pt = bytes([i % 256, (i+1) % 256, (i+2) % 256, (i+3) % 256] * 4)
    else:
        # Random but reproducible pattern
        random.seed(i)
        pt = bytes([random.randint(0, 255) for _ in range(16)])
    
    plaintexts.append(pt)

# Stats tracking
total_guesses = 0
correct_guesses = 0
last_responses = []  # Store recent responses for learning

# Main game loop
for i in range(3*37):
    print(f"\n--- Round {i+1}/111 ---")
    
    try:
        # Wait for prompt and send plaintext
        p.recvuntil(b"Plaintext (hex) ", timeout=5)
        p.sendline(plaintexts[i].hex().encode())
        print(f"Sent: {plaintexts[i].hex()}")
        
        # Receive and analyze response
        response = p.recvline(timeout=5).strip().decode()
        response_bytes = bytes.fromhex(response)
        print(f"Received: {response[:30]}...")
        
        # Make our guess
        guess = analyze_bytes(response_bytes)
        print(f"Guessing: {guess}")
        
        # Send guess and check result
        p.recvuntil(b"Guess what? ", timeout=5)
        p.sendline(str(guess).encode())
        
        result = p.recvline(timeout=5)
        if b"May you be lucky next time" in result:
            print(f"Game over: {result.decode().strip()}")
            # Learn from the mistake for next attempt
            correct_answer = '0' if '0' in result.decode() else '1'
            print(f"Incorrect guess. Actual answer was {correct_answer}")
            
            # For future improvements: add response and correct answer to training data
            last_responses.append((response_bytes, int(correct_answer)))
            break
            
        total_guesses += 1
        correct_guesses += 1
        print(f"Correct! Score: {correct_guesses}/{total_guesses}")
        
        # Save correct responses for learning
        last_responses.append((response_bytes, guess))
        
    except Exception as e:
        print(f"Error: {e}")
        print("Process output:", p.clean(timeout=1).decode(errors='ignore'))
        break

# Final results
if total_guesses == 3*37:
    flag = p.recvline().decode().strip()
    print(f"FLAG: {flag}")
else:
    print(f"Completed {correct_guesses} out of {3*37} rounds")