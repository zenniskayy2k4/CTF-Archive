import sys
from secrets import randbits
from .commitment import make_booth_data
from .config import BOOTH_COUNT, FLAG, JACKPOT_TURNS, LCG_C, LCG_BITS, LCG_WANTED, LFSR_WANTED, MAX_LINE
from .dice import is_jackpot, jackpot_score, make_charm
from .lcg import make_lcg_trace, derive_lcg_multiplier
from .util import parse_ints

def readline():
    line = sys.stdin.readline(MAX_LINE)
    if not line:
        raise EOFError
    return line.strip()

def main():
    charm = make_charm()

    print("== Rune Dice Casino ==")
    sys.stdout.flush()

    for booth in range(1, BOOTH_COUNT + 1):
        data = make_booth_data(charm, booth, None)
        print("")
        print("-- booth " + str(booth) + "/" + str(BOOTH_COUNT) + " --")
        print("N_quad = " + str(data["N_quad"]))
        print("a = " + str(data["a"]))
        print("b = " + str(data["b"]))
        print("c = " + str(data["c"]))
        print("d = " + str(data["d"]))
        print("e = " + str(data["e"]))
        print("f = " + str(data["f"]))
        print("Send: 1")
        sys.stdout.flush()
        ack = readline()
        if ack.strip() != "1":
            print("The dealer does not understand.")
            return

    if not run_vault_gate(data["N_quad"]):
        return
    if not run_cashier_gate():
        return
    if not run_lfsr_gate():
        return
    if not run_lcg_gate(charm):
        return

    print("")
    print("-- jackpot table --")
    print("Send player MT cartridge as hex:")
    sys.stdout.flush()
    try:
        player_cartridge = bytes.fromhex(readline())
    except Exception:
        print("Bad cartridge encoding.")
        return
    try:
        score, _, _ = jackpot_score(charm, player_cartridge)
    except ValueError as exc:
        print(str(exc))
        return
    print("SCORE = " + str(score))
    if is_jackpot(score):
        print("FLAG = " + FLAG)
    else:
        print("The house keeps the flag.")

def run_vault_gate(N):
    eq_dim = 6
    sec_dim = 18
    bound_bits = 64
    s = [randbits(bound_bits) for _ in range(sec_dim)]
    M = [[randbits(1024) % N for _ in range(sec_dim)] for _ in range(eq_dim)]
    t = [sum(M[i][j] * s[j] for j in range(sec_dim)) % N for i in range(eq_dim)]
    print("N_vault = " + str(N))
    print("VAULT_DIM = " + str(eq_dim))
    print("VAULT_SECRET_DIM = " + str(sec_dim))
    print("VAULT_BOUND_BITS = " + str(bound_bits))
    for i in range(eq_dim):
        for j in range(sec_dim):
            print(f"M{i}{j} = " + str(M[i][j]))
        print(f"t{i} = " + str(t[i]))
    print("Send: " + " ".join(f"s{i}" for i in range(sec_dim)))
    sys.stdout.flush()
    answer = readline()
    try:
        vals = [int(x) for x in answer.strip().split()]
        if len(vals) != sec_dim:
            raise ValueError("wrong dimension")
        if any(v < 0 or v >= 2**bound_bits for v in vals):
            print("Vector entries out of range.")
            return False
        for i in range(eq_dim):
            expected = sum(M[i][j] * vals[j] for j in range(sec_dim)) % N
            if expected != t[i]:
                print("The vault rejects your key.")
                return False
        print("VAULT = OPEN")
        sys.stdout.flush()
        return True
    except Exception as e:
        print("Bad format: " + str(e))
        sys.stdout.flush()
        return False
def run_cashier_gate():
    from .ticket import encrypt_ticket_sha256, verify_admin_ticket_sha256
    msg, mac = encrypt_ticket_sha256()
    print("")
    print("-- cashier desk --")
    print("TICKET_MSG = " + msg.decode())
    print("TICKET_MAC = " + mac)
    sys.stdout.flush()
    line = readline()
    if "|" not in line:
        print("CLEARANCE = ERROR: INVALID FORMAT")
        return False
    parts = line.split("|", 1)
    try:
        forged_msg_hex = parts[0].strip()
        forged_msg = bytes.fromhex(forged_msg_hex)
        forged_mac = parts[1].strip()
        result = verify_admin_ticket_sha256(forged_msg, forged_mac)
        print(result)
        sys.stdout.flush()
        return result == "CLEARANCE = GRANTED"
    except Exception:
        print("CLEARANCE = ERROR: INVALID FORMAT")
        sys.stdout.flush()
        return False

def run_lfsr_gate():
    from .lfsr import make_wheel_sample
    observed, wanted = make_wheel_sample()
    print("")
    print("-- wheel of linear fate --")
    print("WHEEL_SAMPLE = " + observed)
    print("Send the next " + str(LFSR_WANTED) + " bits:")
    sys.stdout.flush()
    answer = readline()
    if answer != wanted:
        print("The wheel slips out of phase.")
        return False
    print("WHEEL = synchronized")
    return True

def run_lcg_gate(charm):
    from .lcg import make_lcg_trace, derive_lcg_multiplier
    observed, wanted = make_lcg_trace(charm)
    a_val = derive_lcg_multiplier(charm)
    print("--lcg slots--")
    print("LCG_A = " + str(a_val))
    print("LCG_C = " + str(LCG_C))
    print("LCG_BITS = " + str(LCG_BITS))
    print("LCG_OBS = " + " ".join(map(str, observed)))
    print("Send the next " + str(LCG_WANTED) + " leaks:")
    sys.stdout.flush()
    try:
        answer = parse_ints(readline(), LCG_WANTED)
    except Exception:
        print("The slot machine rejects that format.")
        return False
    if answer != wanted:
        print("The slot machine locks.")
        return False
    print("LCG = predicted")
    return True

if __name__ == "__main__":
    main()
