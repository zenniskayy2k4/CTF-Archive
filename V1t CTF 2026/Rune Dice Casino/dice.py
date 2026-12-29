import random
from secrets import randbelow
from hashlib import sha256

from .config import JACKPOT_TARGET, JACKPOT_TURNS, RUNE_BASE, RUNE_COUNT
from .util import bytes_to_long


def make_charm() -> bytes:
    return bytes(randbelow(256) for _ in range(RUNE_COUNT))


def charm_digits(charm: bytes) -> list[int]:
    return [b - RUNE_BASE for b in charm]


def d6(rng: random.Random) -> int:
    while True:
        value = rng.getrandbits(3)
        if value < 6:
            return value + 1


def public_lane(turn: int) -> int:
    return (turn * 5 + 1 + (turn // 7)) % 6


def cartridge_checksum(cartridge: bytes) -> int:
    words = [int.from_bytes(cartridge[i : i + 4], "big") for i in range(0, len(cartridge), 4)]
    cs = 0
    for w in words:
        cs ^= w
    return cs & 0xFF


def rng_from_cartridge(cartridge: bytes) -> random.Random:
    if len(cartridge) != 624 * 4:
        raise ValueError("MT cartridge must contain exactly 624 32-bit words")
    
    # Verify checksum
    if cartridge_checksum(cartridge) != 0:
        raise ValueError("Cartridge checksum failed: XOR of all 32-bit words must be 0")
    
    words = [int.from_bytes(cartridge[i : i + 4], "big") for i in range(0, len(cartridge), 4)]
    rng = random.Random()
    rng.setstate((3, tuple(words + [624]), None))
    return rng


def jackpot_score(charm: bytes, player_cartridge: bytes) -> tuple[int, list[int], list[int]]:
    house = random.Random(bytes_to_long(charm))
    player = rng_from_cartridge(player_cartridge)

    score = 0
    house_rolls = []
    player_rolls = []
    streak = 0

    for turn in range(JACKPOT_TURNS):
        h = d6(house)
        p = d6(player)
        lane = public_lane(turn)
        outcome = (h + p + lane) % 6

        house_rolls.append(h)
        player_rolls.append(p)
        score += outcome

        if outcome == 5:
            streak += 1
            if streak % 12 == 0:
                score += 3
        else:
            streak = 0

    return score, house_rolls, player_rolls


def is_jackpot(score: int) -> bool:
    return score >= JACKPOT_TARGET
