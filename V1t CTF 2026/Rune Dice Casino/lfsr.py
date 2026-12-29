from secrets import randbits
from .config import LFSR_DEGREE, LFSR_OBSERVED, LFSR_WANTED

def random_bits(count):
    return [randbits(1) for _ in range(count)]

def make_recurrence():
    taps = random_bits(LFSR_DEGREE)
    taps[0] = 1
    taps[-1] = 1
    state = random_bits(LFSR_DEGREE)
    if not any(state):
        state[0] = 1
    return taps, state

def generate_sequence(taps, state, count):
    degree = len(taps)
    seq = state[:]
    while len(seq) < count:
        bit = 0
        window = seq[-degree:]
        for tap, value in zip(taps, window):
            bit ^= tap & value
        seq.append(bit)
    return seq[:count]

def bit_string(bits):
    return "".join(str(bit) for bit in bits)

def make_wheel_sample():
    taps, state = make_recurrence()
    seq = generate_sequence(taps, state, LFSR_OBSERVED + LFSR_WANTED)
    observed = bit_string(seq[:LFSR_OBSERVED])
    wanted = bit_string(seq[LFSR_OBSERVED:])
    return observed, wanted
