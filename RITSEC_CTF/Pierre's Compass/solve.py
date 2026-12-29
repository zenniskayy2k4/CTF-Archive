def solve():
    # We use a raw string (r"...") so the backslashes and quotes are parsed properly.
    alphabet = r"""G!{Qq)EPU-M7yNAKnF%fS=\Z?;+.T2/8Lx65'@*VBw,#k:|~Dr`eOa9H"hb>3^<Jp}[&$iXogzl4vWu(tsc]1YmC_RI0jd"""
    n_chars = len(alphabet)

    m1, m2, m3 = 95, 37, 19
    s1, s2, s3 = 11, 29, 7

    # Generate enough characters to recover a long flag/message
    SEQ_LEN = 60 

    print("[*] Precomputing sequences...")
    # Precompute all possible LCG sequences for c=0 (Multiplicative CGs)
    seq1, seq2, seq3 = [], [], []
    
    for a in range(m1):
        seq = []
        x = s1
        for _ in range(SEQ_LEN):
            seq.append(x)
            x = (a * x) % m1
        seq1.append(seq)

    for a in range(m2):
        seq = []
        x = s2
        for _ in range(SEQ_LEN):
            seq.append(x)
            x = (a * x) % m2
        seq2.append(seq)

    for a in range(m3):
        seq = []
        x = s3
        for _ in range(SEQ_LEN):
            seq.append(x)
            x = (a * x) % m3
        seq3.append(seq)

    print("[*] Brute-forcing all 66,785 combinations of multipliers...")

    # We will test common combinations of the outputs (Pierre L'Ecuyer usually subtracts alternating ones)
    signs = [
        (1, -1, 1),
        (1, 1, 1),
        (1, 1, -1),
        (1, -1, -1)
    ]

    # CTF format clues or readable English keywords
    keywords = ["RITSEC{", "RS{", "FLAG{", "PIERRE", "COMPASS"]

    for a1 in range(m1):
        for a2 in range(m2):
            for a3 in range(m3):
                
                # Check integer combinations
                for sgn1, sgn2, sgn3 in signs:
                    idx = [(sgn1*seq1[a1][i] + sgn2*seq2[a2][i] + sgn3*seq3[a3][i]) % n_chars for i in range(SEQ_LEN)]
                    msg = "".join(alphabet[i] for i in idx)
                    
                    upper_msg = msg.upper()
                    if any(kw in upper_msg for kw in keywords):
                        print(f"\n[+] SUCCESS! Found readable sequence!")
                        print(f"    Parameters: a1={a1}, a2={a2}, a3={a3}, signs=({sgn1},{sgn2},{sgn3})")
                        print(f"    Message: {msg}")

                # Additionally check Wichmann-Hill's specific float combining method just in case
                wh_idx = [int(((seq1[a1][i]/m1 + seq2[a2][i]/m2 + seq3[a3][i]/m3) % 1.0) * n_chars) for i in range(SEQ_LEN)]
                wh_msg = "".join(alphabet[i] for i in wh_idx)
                
                if any(kw in wh_msg.upper() for kw in keywords):
                    print(f"\n[+] SUCCESS! Found readable sequence! (Wichmann-Hill algorithm)")
                    print(f"    Parameters: a1={a1}, a2={a2}, a3={a3}")
                    print(f"    Message: {wh_msg}")

if __name__ == "__main__":
    solve()