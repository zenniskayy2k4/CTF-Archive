S = 22263691028918788395010325066307464924652601045336492930678310479674861811846

for x in (2*S, 2*S + 1):
    q, r = divmod(x, 59049)

    n = 59051*q + r

    data = n.to_bytes(
        (n.bit_length() + 7) // 8,
        "big"
    )

    print(data)
    print("check =", n//2 - n//59051 == S)