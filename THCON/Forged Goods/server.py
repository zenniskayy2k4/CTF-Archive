import hashlib
import json
import os
import sys
import time
import secrets
import numpy as np

FLAG = os.environ["FLAG"]

class TropMat:
    def __init__(self, entries):
        self.m = np.array(entries, dtype=np.int64)
        if self.m.ndim == 1:
            self.m = self.m.reshape(-1, 1)

    @staticmethod
    def random(rows, cols, lo=0, hi=255):
        return TropMat([[secrets.randbelow(hi - lo + 1) + lo
                         for _ in range(cols)] for _ in range(rows)])

    @property
    def shape(self):
        return self.m.shape

    def __eq__(self, other):
        return np.array_equal(self.m, other.m)

    def __ne__(self, other):
        return not self.__eq__(other)

    def __add__(self, other):
        return TropMat(np.minimum(self.m, other.m))

    def __mul__(self, other):
        r1, c1 = self.m.shape
        r2, c2 = other.m.shape
        assert c1 == r2
        a, b = self.m, other.m
        return TropMat([[int(np.min(a[i, :] + b[:, j]))
                         for j in range(c2)] for i in range(r1)])

    def tolist(self):
        return self.m.tolist()


K_DIM, M_DIM, N_DIM = 7, 8, 8


def hash_message(msg):
    h = hashlib.sha3_512(msg.encode()).digest()
    return TropMat([[h[(i * M_DIM + j) % len(h)]
                     for j in range(M_DIM)] for i in range(N_DIM)])


def keygen():
    X = TropMat.random(M_DIM, K_DIM, 0, 255)
    Y = TropMat.random(K_DIM, N_DIM, 0, 255)
    return (X, Y), X * Y


def sign(msg, private_key):
    X, Y = private_key
    ts_msg = msg + "\n" + time.asctime()
    M = hash_message(ts_msg)
    while True:
        U = TropMat.random(N_DIM, K_DIM, 0, 255)
        A = M * X + U
        if A != U:
            break
    while True:
        V = TropMat.random(K_DIM, M_DIM, 0, 255)
        B = Y * M + V
        if B != V:
            break
    return (ts_msg, M, A, B, X * V, U * Y, U * V)


def verify(sig, pub_key):
    T = pub_key
    ts_msg, M_given, A, B, P, R, S = sig
    M = hash_message(ts_msg)
    if M != M_given:
        return False
    W = A * B
    if W == S:
        return False
    return W == (M * T * M + M * P + R * M + S)


ORDERS = [
    "REQ-40291: 500x Servo Motor SM-7700",
    "REQ-40292: 200x Power Cell PC-9000",
    "REQ-40293: 1000x Titanium Chassis Frame",
    "REQ-40294: 50x Neural Processing Unit NPU-X1",
    "REQ-40295: 300x Hydraulic Actuator HA-500",
]


def main():
    priv, pub = keygen()

    signed_orders = []
    for order in ORDERS:
        ts_msg, M, A, B, P, R, S = sign(order, priv)
        signed_orders.append({
            "order": order,
            "timestamped_msg": ts_msg,
            "M": M.tolist(), "A": A.tolist(), "B": B.tolist(),
            "P": P.tolist(), "R": R.tolist(), "S": S.tolist(),
        })

    print("Supply Chain Verification Terminal")
    print()

    while True:
        print("  [1] View public key")
        print("  [2] View signed orders")
        print("  [3] Submit private key")
        print("  [4] Exit")

        try:
            choice = input("\n> ").strip()
        except EOFError:
            break

        if choice == "1":
            print(f"\nPublic key T ({M_DIM}x{N_DIM}):")
            print(json.dumps(pub.tolist()))
            print()

        elif choice == "2":
            print(f"\nIntercepted signed orders ({len(signed_orders)}):\n")
            for i, s in enumerate(signed_orders):
                print(f"  Order #{i+1}: {json.dumps(s)}")
            print()

        elif choice == "3":
            print(f"\nProvide X ({M_DIM}x{K_DIM}) and Y ({K_DIM}x{N_DIM})")
            print(f"such that X * Y = T")
            print(f"Format: JSON with keys X, Y\n")
            try:
                line = input("> ").strip()
                data = json.loads(line)
                X_recv = TropMat(data["X"])
                Y_recv = TropMat(data["Y"])

                if X_recv.shape != (M_DIM, K_DIM) or Y_recv.shape != (K_DIM, N_DIM):
                    print("Wrong dimensions.\n")
                    continue

                if X_recv.m.min() < 0 or X_recv.m.max() > 255:
                    print("X entries out of range [0,255].\n")
                    continue
                if Y_recv.m.min() < 0 or Y_recv.m.max() > 255:
                    print("Y entries out of range [0,255].\n")
                    continue

                if (X_recv * Y_recv) == pub:
                    print(f"\n{FLAG}\n")
                    break
                else:
                    print("X * Y != T\n")
            except Exception as e:
                print(f"Error: {e}\n")

        elif choice == "4":
            break

        else:
            print("Unknown command.\n")


if __name__ == "__main__":
    main()
