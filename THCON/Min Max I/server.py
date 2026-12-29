import os
import json
import secrets

FLAG = os.environ["FLAG"]

N = 8


def encrypt_block(K, block):
    n = len(K)
    c = []
    for i in range(n):
        c.append(min(K[i][j] + block[j] for j in range(n)))
    return c


def encrypt_data(K, data):
    while len(data) % N != 0:
        data.append(0)
    ct = []
    for i in range(0, len(data), N):
        ct.append(encrypt_block(K, data[i:i + N]))
    return ct


def main():
    K = [[secrets.randbelow(50) + 1 for _ in range(N)] for _ in range(N)]
    ct = encrypt_data(K, list(FLAG.encode()))

    print("Console locked.")
    print()

    while True:
        print("  [1] Unlock")
        print("  [2] Info")

        try:
            choice = input("\n> ").strip()
        except EOFError:
            break

        if choice == "1":
            try:
                ans = json.loads(input("code> ").strip())
                if encrypt_data(K, ans) == ct:
                    print(FLAG)
                    break
                else:
                    print("Access denied.")
            except Exception:
                print("Invalid input.")

        elif choice == "2":
            print()
            print(f"  Terminal:  B-7")
            print(f"  Last user: vcrypt")
            print(f"  Uptime:    247 days")
            print(f"  Lock mode: custom cipher")
            print(f"  K: {json.dumps(K)}")
            print(f"  ct: {json.dumps(ct)}")
            print()

        else:
            print("Unknown command.")


if __name__ == "__main__":
    main()
