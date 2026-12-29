from Crypto.Util.number import getRandomRange
from random import getrandbits


class TLCG:
    MASK_BITS = 512
    MASK = (1 << MASK_BITS) - 1

    def __init__(self, p):
        self.p = p
        self.A = getRandomRange(2, p - 1)
        self.C = getRandomRange(1, p - 1)
        self.x = getRandomRange(0, p)

    def next(self):
        self.x = (self.A * self.x + self.C) % self.p
        return self.x & self.MASK


class GetRandBits:
    def __init__(self, bits=1024):
        self.bits = bits

    def next(self):
        return getrandbits(self.bits)
