from pathlib import Path
import sys
MASK=(1<<64)-1
G=0x9e3779b97f4a7c15
C1=0xbf58476d1ce4e5b9
C2=0x94d049bb133111eb

def fin(x):
    x &= MASK
    x=((x^(x>>30))*C1)&MASK
    x=((x^(x>>27))*C2)&MASK
    return (x^(x>>31))&MASK

def sm(x): return fin((x+G)&MASK)

def rol(x,r): r&=63; return ((x<<r)|(x>>(64-r)))&MASK

def base_seed(q48,qcd8,q98,qa0,qa8,qb0,qb8,c,chunk):
    x = q48 ^ qcd8 ^ qa0 ^ q98 ^ rol(qa8,9) ^ rol(qb0,17) ^ rol(c[0],1) ^ chunk ^ qb8 ^ c[chunk&7]
    for k in range(8):
        y=sm(x)
        if k==7: return y
        x = y ^ rol(c[k+1], k+2) ^ c[(chunk+k+1)&7]

def transform_block(plain,q48,qcd8,q98,qa0,qa8,qb0,qb8,c,chunk):
    b=bytearray(plain.ljust(64,b'\0')[:64])
    base=base_seed(q48,qcd8,q98,qa0,qa8,qb0,qb8,c,chunk)
    s=(base+G)&MASK
    for i in range(64):
        v=fin((rol(base,i&31)+s)&MASK)
        b[i]^=(v ^ (v>>23))&255
        s=(s+G)&MASK
    for rnd in range(9):
        sr=sm(rol(base,rnd+3) ^ (rnd ^ base))
        for j in range(32):
            v=sm(((j<<9)^sr^b[32+j])&MASK)
            b[j]=(b[j]+(v&255)+((v>>29)&255))&255
        for j in range(32):
            v=sm(((j<<17)^sr^b[j])&MASK)
            b[32+j]^=(v&255)^((v>>31)&255)
    return bytes(b)

def inv_block(cipher,q48,qcd8,q98,qa0,qa8,qb0,qb8,c,chunk):
    b=bytearray(cipher)
    base=base_seed(q48,qcd8,q98,qa0,qa8,qb0,qb8,c,chunk)
    # inverse rounds
    for rnd in range(8,-1,-1):
        sr=sm(rol(base,rnd+3) ^ (rnd ^ base))
        # invert upper xor using lower current
        for j in range(32):
            v=sm(((j<<17)^sr^b[j])&MASK)
            b[32+j]^=(v&255)^((v>>31)&255)
        # invert lower add using upper now original for this round
        for j in range(32):
            v=sm(((j<<9)^sr^b[32+j])&MASK)
            b[j]=(b[j]-(v&255)-((v>>29)&255))&255
    # inverse initial xor
    s=(base+G)&MASK
    for i in range(64):
        v=fin((rol(base,i&31)+s)&MASK)
        b[i]^=(v ^ (v>>23))&255
        s=(s+G)&MASK
    return bytes(b)

if __name__=='__main__':
    p68=Path('/mnt/data/d3_e1_p68.bin').read_bytes(); p70=Path('/mnt/data/d3_e1_p70.bin').read_bytes()[18*64:19*64]
    q48=0x427; qcd8=0xb0c784992608d82c
    q98=0xb1c9131597f05580; qa0=0xaf8ae0e074eebee4; qa8=0xfd68470045f941fd; qb0=0x26491e3a57ec645d; qb8=0x006121d680239678
    c=[0x73535e872ec1f2e4,0xb2e368a3f3e076ad,0x54ff6bbfcefa7c6b,0x4ffb208c571aba13,0xdeb92c115844cc4a,0xd5c23ca77e19c9de,0xbf30ada301276172,0x93ab36a157f830ef]
    out=transform_block(p68[:64],q48,qcd8,q98,qa0,qa8,qb0,qb8,c,0)
    print('forward',out==p70,sum(a!=b for a,b in zip(out,p70)),out[:16].hex(),p70[:16].hex())
    inv=inv_block(p70,q48,qcd8,q98,qa0,qa8,qb0,qb8,c,0)
    print('inverse',inv==p68.ljust(64,b'\0')[:64],inv[:64].hex(),p68[:64].hex())
