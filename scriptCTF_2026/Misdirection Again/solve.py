from functools import lru_cache

bits = open("enc.txt").read().strip()

# binary -> integer -> decimal string
dec = str(int(bits, 2))

@lru_cache(None)
def dfs(i):
    if i == len(dec):
        return ""

    for size in (2, 3):
        part = dec[i:i + size]
        if not part:
            continue

        value = int(part)
        if 32 <= value <= 126:
            tail = dfs(i + size)
            if tail is not None:
                return chr(value) + tail

    return None

flag = dfs(0)
print(flag)