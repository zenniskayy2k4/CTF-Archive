from hashlib import sha256
from Crypto.Util.number import getPrime
from secrets import randbits
from .config import COPPER_BITS

def make_booth_data(charm, booth_id, N_unused):
    while True:
        pp = getPrime(COPPER_BITS // 2)
        qq = getPrime(COPPER_BITS // 2)
        N_i = pp * qq
        if N_i.bit_length() >= COPPER_BITS:
            break
    
    m1 = int.from_bytes(charm[:16], "big")
    m0 = int.from_bytes(charm[16:], "big")
    
    a = randbits(COPPER_BITS) % N_i
    b = randbits(COPPER_BITS) % N_i
    c_coef = randbits(COPPER_BITS) % N_i
    d = randbits(COPPER_BITS) % N_i
    e = randbits(COPPER_BITS) % N_i
    f = (-(a*m1*m1 + b*m0*m0 + c_coef*m1*m0 + d*m1 + e*m0)) % N_i
    
    return {
        "N_quad": N_i,
        "a": a, "b": b, "c": c_coef, "d": d, "e": e, "f": f,
    }
