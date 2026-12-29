base = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789"
    "æøåÆØÅ .,!?-:()[]/{}=<>+_@^|~%$#&*`“';"
)

with open("baked_pie.txt", encoding="utf-8") as f:
    ct = f.read()

with open("unbaked_pi.txt") as f:
    pie = f.read()


# =========================================================
# Step 1: recover the 64-byte key
#
# First ciphertext quarter = 33 * key mod 100.
# inverse(33, 100) = 97.
# =========================================================

n = len(ct) // 4
assert n == 64

inv33 = pow(33, -1, 100)

key = "".join(
    base[(base.index(c) * inv33) % 100]
    for c in ct[:n]
)

print("[+] key:", key)


# =========================================================
# Original algorithms, without importing secret.py
# =========================================================

def pie_crypt(text: str, key: str, decrypt=False):
    out = ""
    i = sum(base.index(c) for c in key)
    j = 0

    for c in text:
        d1 = int(pie[i % len(pie)])
        i += base.index(key[j % len(key)])
        j += 1

        d2 = int(pie[i % len(pie)])
        i += base.index(key[j % len(key)])
        j += 1

        shift = 10 * d1 + d2

        out += base[
            (
                base.index(c)
                + (-shift if decrypt else shift)
            ) % len(base)
        ]

    return out


def custom_ingredient(text, key, decrypt=False, rounds=16):
    if decrypt:
        n = len(text) // 4
        previous_left, previous_right, left, right = [
            text[i*n:(i+1)*n]
            for i in range(4)
        ]
    else:
        left = text[:len(text)//2]
        right = text[len(text)//2:]
        previous_left = "A" * len(left)
        previous_right = "A" * len(right)

    def custom_xor(s1, s2, decrypt=False):
        return "".join(
            base[
                (
                    base.index(c1)
                    + base.index(c2) * (-1 if decrypt else 1)
                ) % len(base)
            ]
            for c1, c2 in zip(s1, s2)
        )

    def round_function(previous_left, previous_right, left, right):
        if decrypt:
            new_right = left
            new_left = custom_xor(
                right,
                custom_xor(new_right, key),
                True
            )

            return (
                new_left,
                new_right,
                previous_left,
                previous_right,
            )

        new_left = previous_right
        new_right = custom_xor(
            previous_left,
            custom_xor(previous_right, key)
        )

        return left, right, new_left, new_right

    for _ in range(rounds - 1):
        previous_left, previous_right, left, right = round_function(
            previous_left,
            previous_right,
            left,
            right
        )

    return "".join(
        round_function(
            previous_left,
            previous_right,
            left,
            right
        )
    )


# =========================================================
# Step 2: undo custom ingredient
# =========================================================

tmp = custom_ingredient(ct, key, decrypt=True)

n = len(tmp) // 4

# Initial state was:
# A*64 || A*64 || left || right
assert tmp[:2*n] == "A" * (2*n)

pi_encrypted_flag = tmp[2*n:]


# =========================================================
# Step 3: undo pi cipher
# =========================================================

flag = pie_crypt(pi_encrypted_flag, key, decrypt=True)

print("[+] flag:", flag)