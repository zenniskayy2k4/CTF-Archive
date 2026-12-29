from Crypto.Util.number import getPrime
from rng import GetRandBits, TLCG
from secret import flag


ORACLE_LIMIT = 0x1337
G = 2


def run_stage(stage, rng, p, oracle_count):
    pp = getPrime(1024)
    q = p - 1
    print(f"{p=}")
    if isinstance(rng, TLCG):
        print(f"A={rng.A}")
        print(f"C={rng.C}")

    w = rng.next()
    y = pow(G, w, p)
    while oracle_count < ORACLE_LIMIT:
        oracle_count += 1
        print(f"Stage {stage}")
        print(f"BabyZKP Round: {hex(oracle_count)}")
        r = rng.next()
        a = pow(G, r, p)
        print(f"{a=}")
        e = int(input("e="))
        if e.bit_length() < 1023 or e > q - 1 or e < 0:
            print("bad hacker")
            exit()
        z = (r + e * w) % pp
        print(f"{z=}")
        status = input("verifier accept? (Y/N)")
        if status == "Y":
            break
    else:
        print("failed")
        exit()

    inp_w = int(input("w="))
    if inp_w != w:
        print("failed")
        exit()
    return oracle_count


cnt = 0
p1 = getPrime(1024)
cnt = run_stage(1, TLCG(p1), p1, cnt)
cnt = run_stage(2, GetRandBits(), getPrime(1024), cnt)
print(flag)
