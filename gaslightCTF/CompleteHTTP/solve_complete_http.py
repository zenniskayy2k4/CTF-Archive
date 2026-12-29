#!/usr/bin/env python3
import sys, struct, socket, math, hashlib, hmac, re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

B = 1 << 32
H = 1 << 31


def parse_pcapng(path):
    data = Path(path).read_bytes()
    pos = 0
    payloads = {}
    while pos + 12 <= len(data):
        btype, blen = struct.unpack_from('<II', data, pos)
        body = data[pos + 8:pos + blen - 4]
        if btype == 6:  # Enhanced Packet Block
            caplen = struct.unpack_from('<I', body, 12)[0]
            pkt = body[20:20 + caplen]
            if len(pkt) < 24:
                pos += blen
                continue
            # macOS loopback/null header: 4-byte address family, then IPv4.
            ip = pkt[4:]
            if not ip or ip[0] >> 4 != 4 or ip[9] != 6:
                pos += blen
                continue
            ihl = (ip[0] & 15) * 4
            total = int.from_bytes(ip[2:4], 'big')
            src = socket.inet_ntoa(ip[12:16])
            dst = socket.inet_ntoa(ip[16:20])
            tcp = ip[ihl:total]
            sport, dport, seq, ack, off_flags = struct.unpack('!HHIIH', tcp[:14])
            doff = (off_flags >> 12) * 4
            payload = tcp[doff:]
            if payload:
                payloads.setdefault((src, sport, dst, dport), []).append((seq, payload))
        pos += blen
    streams = {k: b''.join(p for _, p in sorted(v)) for k, v in payloads.items()}
    return streams


def tls_records(stream):
    out, i = [], 0
    while i + 5 <= len(stream):
        typ = stream[i]
        ver = stream[i + 1:i + 3]
        ln = int.from_bytes(stream[i + 3:i + 5], 'big')
        out.append((typ, ver, stream[i + 5:i + 5 + ln]))
        i += 5 + ln
    return out


def handshake_messages(fragment):
    out, i = [], 0
    while i + 4 <= len(fragment):
        hlen = int.from_bytes(fragment[i + 1:i + 4], 'big')
        if i + 4 + hlen > len(fragment):
            break
        out.append(fragment[i:i + 4 + hlen])
        i += 4 + hlen
    return out


def recover_sparse_rsa_factors(n):
    limbs = []
    x = n
    while x:
        limbs.append(x & (B - 1))
        x >>= 32

    # p and q were generated as 32 base-2^32 limbs. Every limb is only one
    # nonzero byte, except the top limb, which is 0x80000000 | byte.
    pairs = []
    for a in range(1, 256, 2):
        if limbs[0] % a == 0:
            b = limbs[0] // a
            if 1 <= b <= 255 and (b & 1):
                pairs.append((a, b))

    lows = []
    for p0, q0 in pairs:
        sols = [([p0], [q0])]
        for k in range(1, 31):
            new = []
            for p, q in sols:
                known = sum(p[i] * q[k - i] for i in range(1, k))
                target = limbs[k] - known
                for pk in range(1, 256):
                    rem = target - q0 * pk
                    if rem % p0:
                        continue
                    qk = rem // p0
                    if 1 <= qk <= 255:
                        new.append((p + [pk], q + [qk]))
            sols = new
            if not sols:
                break
        lows.extend(sols)

    for p_low, q_low in lows:
        for pt in range(1, 256):
            p_limbs = p_low + [H | pt]
            p = sum(v * (B ** i) for i, v in enumerate(p_limbs))
            if n % p:
                continue
            q = n // p
            # sanity-check q has the same sparse-limb shape
            q_limbs = [(q >> (32 * i)) & (B - 1) for i in range(32)]
            if all(1 <= v <= 255 for v in q_limbs[:31]) and (q_limbs[31] & H) == H and 1 <= (q_limbs[31] & 0xff) <= 255:
                return p, q
    raise ValueError('could not factor sparse RSA modulus')


def tls_prf(secret, label, seed, outlen):
    seed = label.encode() + seed
    out = b''
    a = seed
    while len(out) < outlen:
        a = hmac.new(secret, a, hashlib.sha256).digest()
        out += hmac.new(secret, a + seed, hashlib.sha256).digest()
    return out[:outlen]


def decrypt_tls_cbc(record_fragment, mac_key, enc_key, seq, typ, ver=b'\x03\x03'):
    iv, ct = record_fragment[:16], record_fragment[16:]
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    dec = cipher.decryptor().update(ct) + cipher.decryptor().finalize()
    padlen = dec[-1]
    if dec[-padlen - 1:] != bytes([padlen]) * (padlen + 1):
        raise ValueError('bad TLS padding')
    body_mac = dec[:-padlen - 1]
    body, mac = body_mac[:-20], body_mac[-20:]
    calc = hmac.new(mac_key, seq.to_bytes(8, 'big') + bytes([typ]) + ver + len(body).to_bytes(2, 'big') + body, hashlib.sha1).digest()
    if mac != calc:
        raise ValueError('bad TLS MAC')
    return body


def main():
    pcap_path = sys.argv[1] if len(sys.argv) > 1 else 'complete-http.pcapng'
    streams = parse_pcapng(pcap_path)
    client_stream = next(v for k, v in streams.items() if k[3] == 1337)
    server_stream = next(v for k, v in streams.items() if k[1] == 1337)
    crecs = tls_records(client_stream)
    srecs = tls_records(server_stream)

    ch = handshake_messages(crecs[0][2])[0]
    sh = handshake_messages(srecs[0][2])[0]
    cert_msg = handshake_messages(srecs[1][2])[0]
    shd = handshake_messages(srecs[2][2])[0]
    cke = handshake_messages(crecs[1][2])[0]

    client_random = ch[4 + 2:4 + 34]
    server_random = sh[4 + 2:4 + 34]
    cert_body = cert_msg[4:]
    cert_len = int.from_bytes(cert_body[3:6], 'big')
    cert_der = cert_body[6:6 + cert_len]
    pub = x509.load_der_x509_certificate(cert_der).public_key().public_numbers()
    n, e = pub.n, pub.e

    p, q = recover_sparse_rsa_factors(n)
    lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
    d = pow(e, -1, lam)

    cke_body = cke[4:]
    clen = int.from_bytes(cke_body[:2], 'big')
    c = int.from_bytes(cke_body[2:2 + clen], 'big')
    block = pow(c, d, n).to_bytes(clen, 'big')
    premaster = block[block.index(b'\x00', 2) + 1:]

    transcript = ch + sh + cert_msg + shd + cke
    session_hash = hashlib.sha256(transcript).digest()

    # The server negotiated RFC 7627 Extended Master Secret.
    candidates = [
        tls_prf(premaster, 'extended master secret', session_hash, 48),
        tls_prf(premaster, 'master secret', client_random + server_random, 48),
    ]

    for master in candidates:
        kb = tls_prf(master, 'key expansion', server_random + client_random, 72)
        cmac, smac = kb[:20], kb[20:40]
        ckey, skey = kb[40:56], kb[56:72]
        try:
            client_finished = decrypt_tls_cbc(crecs[3][2], cmac, ckey, 0, 22)
            expected = tls_prf(master, 'client finished', session_hash, 12)
            if client_finished[4:] != expected:
                continue
            response = decrypt_tls_cbc(srecs[5][2], smac, skey, 1, 23)
            print(response.decode(errors='replace'))
            m = re.search(rb'[A-Za-z0-9_{}?-]*CTF\{[^}\r\n]+\}', response)
            if m:
                print('\nFLAG:', m.group(0).decode())
            return
        except Exception:
            pass
    raise ValueError('could not decrypt TLS records')


if __name__ == '__main__':
    main()
