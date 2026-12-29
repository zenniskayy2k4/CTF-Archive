import hashlib
import re
from datetime import datetime, timezone, timedelta

def decode(ciphertext, timestamp):
    # Calculate the MD5 hash of the timestamp
    h = hashlib.md5(str(int(timestamp)).encode()).hexdigest()
    res = ""
    for i, c in enumerate(ciphertext):
        if c.isalpha():
            # Calculate the shift value based on the hash and index
            v = (int(h[i % len(h)], 16) + i * 3) % 26
            # Decode the character
            if c.isupper():
                res += chr((ord(c) - v - ord('A')) % 26 + ord('A'))
            else:
                res += chr((ord(c) - v - ord('a')) % 26 + ord('a'))
        else:
            res += c # Non-alphabetic characters remain unchanged
    return res

ciphertext = "INNVC{rJXKrb_FFg_NFTx_FMHDWFmX!!}"
flag_pattern = re.compile(r'BDSEC\{.+\}') # Adjusted to match the expected flag format

# Brute-force the timezone offset
for offset in range(-12, 15):
    # Create a timezone object with the current offset
    tz = timezone(timedelta(hours=offset))
    # Create a datetime object for the given date and time in the specified timezone
    dt = datetime(2024, 3, 15, 14, 30, 0, tzinfo=tz)
    
    ts = dt.timestamp() # Convert to seconds since epoch
    plaintext = decode(ciphertext, ts)
    
    if flag_pattern.match(plaintext):
        print(f"UTC{offset:+d}: {plaintext}")