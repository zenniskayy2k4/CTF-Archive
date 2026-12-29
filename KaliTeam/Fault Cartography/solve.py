#!/usr/bin/env python3
import struct, subprocess, os, sys
MASK=(1<<64)-1
M1=0xbf58476d1ce4e5b9
M2=0x94d049bb133111eb

def mix(x):
    x &= MASK
    x ^= x >> 30
    x = (x * M1) & MASK
    x ^= x >> 27
    x = (x * M2) & MASK
    x ^= x >> 31
    return x & MASK

def rol(x,r):
    r &= 63; x &= MASK
    if r == 0: return x
    return ((x << r) | (x >> (64-r))) & MASK

def ror(x,r):
    r &= 63; x &= MASK
    if r == 0: return x
    return ((x >> r) | (x << (64-r))) & MASK

def qwords(b):
    return list(struct.unpack('<6Q', bytes(b)))

def from_qwords(q):
    return bytearray(struct.pack('<6Q', *[x & MASK for x in q]))

def modinv_odd(a):
    # Python 3.8+: pow inverse modulo 2^64, valid if a odd
    return pow(a & MASK, -1, 1<<64)

def decrypt_node(raw, idx, seed):
    qs=list(struct.unpack('<QQQ',raw))
    salt=(idx * 0xd6e8feb86659fd93) & MASK
    add=0
    for j in range(3):
        qs[j] ^= mix(seed ^ add ^ salt ^ 0x6a09e667f3bcc909)
        qs[j] &= MASK
        add=(add + 0xa0761d6478bd642f) & MASK
    return struct.pack('<QQQ',*qs)

def parse_node(b):
    return {
        't': b[0], 'mode': b[1], 'a': b[2], 'b': b[3], 'rot': b[4], 'dir': b[5] & 3,
        'v': struct.unpack_from('<H', b, 6)[0],
        'key': struct.unpack_from('<Q', b, 8)[0],
        'val': struct.unpack_from('<Q', b, 16)[0],
        'raw': b,
    }

def apply_op(g, n):
    g=g[:]
    t=n['t']; mode=n['mode']; r=n['a']%6; s=n['b']%6; rot=n['rot']&63; key=n['key']; v=n['v']
    if t==0:
        if mode==0:
            # SIGILL/add
            g[r] = (g[r] + rol(g[s] ^ key, rot)) & MASK
        else:
            # SIGILL/affine multiply
            A = (((v * 0x1000000010000) & MASK) | ((v ^ 0xa55a) & 0xffff) | 1) & MASK
            g[r] = (A * ((key + g[r]) & MASK)) & MASK
    elif t==1:
        if mode==0:
            # SIGFPE/swap-xor
            oldr, olds = g[r], g[s]
            tmp = oldr ^ rol((key + olds) & MASK, rot)
            g[r] = olds
            g[s] = tmp
        else:
            # SIGFPE/xor
            g[r] ^= rol(g[s] ^ key, rot)
            g[r] &= MASK
    elif t==2:
        if mode==0:
            # SIGSEGV/rotation of six qwords. shift is (a%6)%5 + 1
            shift = (r % 5) + 1
            ng=[0]*6
            for i in range(6):
                ng[(shift+i)%6] = g[i]
            g=ng
        else:
            # SIGSEGV/rotate-xor one lane
            g[r] = rol(g[r] ^ key, rot)
    else:
        raise ValueError('bad node')
    return [x&MASK for x in g]

def invert_op(g, n):
    g=g[:]
    t=n['t']; mode=n['mode']; r=n['a']%6; s=n['b']%6; rot=n['rot']&63; key=n['key']; v=n['v']
    if t==0:
        if mode==0:
            if r==s:
                raise ValueError('hard self-reference in t0 mode0')
            g[r] = (g[r] - rol(g[s] ^ key, rot)) & MASK
        else:
            A = (((v * 0x1000000010000) & MASK) | ((v ^ 0xa55a) & 0xffff) | 1) & MASK
            invA = modinv_odd(A)
            g[r] = ((g[r] * invA) - key) & MASK
    elif t==1:
        if mode==0:
            if r==s:
                raise ValueError('hard self-reference in t1 mode0')
            # forward: new[r]=old[s], new[s]=old[r]^rol(key+old[s])
            newr, news = g[r], g[s]
            old_s = newr
            old_r = news ^ rol((key + old_s) & MASK, rot)
            g[r] = old_r & MASK
            g[s] = old_s & MASK
        else:
            if r==s:
                raise ValueError('hard self-reference in t1 mode1')
            # g[s] unchanged
            g[r] ^= rol(g[s] ^ key, rot)
            g[r] &= MASK
    elif t==2:
        if mode==0:
            shift = (r % 5) + 1
            og=[0]*6
            for i in range(6):
                og[i] = g[(shift+i)%6]
            g=og
        else:
            g[r] = ror(g[r], rot) ^ key
            g[r] &= MASK
    else:
        raise ValueError('bad node')
    return [x&MASK for x in g]

def decrypt_target(enc, state):
    out=bytearray(enc)
    for i in range(0x30):
        q=i>>3
        k=mix(((q*0xe7037ed1a0b428db)&MASK) ^ state ^ 0x243f6a8885a308d3)
        out[i] ^= (k>>(8*(i&7))) & 0xff
    return out

def init_xor_unmask(mem, seed):
    # mem = padded_input ^ keystream => padded_input = mem ^ keystream
    qs=qwords(mem)
    add=0
    for i in range(6):
        qs[i] ^= mix(seed ^ add ^ 0xbadc0ffee0ddf00d)
        qs[i] &= MASK
        add=(add+0x9e3779b97f4a7c15)&MASK
    return from_qwords(qs)

def init_xor_mask(padded, seed):
    return init_xor_unmask(padded, seed) # xor is symmetric

def solve(map_path='/mnt/data/faultline.map'):
    data=open(map_path,'rb').read()
    h=data[:0x4e]
    assert h[:4]==b'FLT2'
    ver=struct.unpack_from('<H',h,4)[0]
    nsteps=struct.unpack_from('<H',h,6)[0]
    inlen=struct.unpack_from('<H',h,8)[0]
    assert struct.unpack_from('<H',h,10)[0] == 0x30
    sx=h[12]; sy=h[13]
    seed=struct.unpack_from('<Q',h,14)[0]
    enc_target=h[0x16:0x16+0x30]
    # checksum sanity
    hv=struct.unpack_from('<Q',h,0x46)[0]
    calc=mix(((sx<<4) ^ seed ^ sy ^ (nsteps<<32) ^ (inlen<<8) ^ 0x464c543248454144) & MASK)
    assert calc == hv
    records=[data[0x4e+i*24:0x4e+(i+1)*24] for i in range(256)]
    x=((seed>>8)&0xf)^sx
    y=((seed>>20)&0xf)^sy
    state=mix(seed ^ 0x1bd11bdaa9fc1a22)
    path=[]
    for step in range(nsteps):
        if not (0 <= x <= 15 and 0 <= y <= 15):
            raise ValueError(f'path left map at {step}: {(x,y)}')
        idx=x+16*y
        nb=decrypt_node(records[idx], idx, seed)
        n=parse_node(nb)
        if n['t']>2 or n['mode']>1:
            raise ValueError(f'bad node at {step}: {idx} {nb.hex()}')
        path.append((x,y,n))
        state=mix(state ^ n['val'] ^ y ^ (x<<8) ^ ((step*0x9e3779b97f4a7c15)&MASK))
        if step + 1 >= nsteps:
            break
        x += [0,1,0,-1][n['dir']]
        y += [-1,0,1,0][n['dir']]
    final_mem=decrypt_target(enc_target, state)
    g=qwords(final_mem)
    for _,_,n in reversed(path):
        g=invert_op(g,n)
    initial_mem=from_qwords(g)
    padded=init_xor_unmask(initial_mem, seed)
    route=padded[:inlen]
    return route, padded, path, state, final_mem

if __name__=='__main__':
    route,padded,path,state,final_mem=solve()
    print('route/input length:', len(route))
    print('route bytes:', route)
    try:
        print('route text:', route.decode())
    except UnicodeDecodeError:
        print('route hex:', route.hex())
    print('final state:', hex(state))
    print('fault sequence:', ''.join('IFS'[n['t']] for _,_,n in path))
    print('direction sequence:', ''.join('NESW'[n['dir']] for _,_,n in path[:-1]))
    # verify local binary
    p=subprocess.run(['/mnt/data/faultline', route.decode()], cwd='/mnt/data', stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    print('binary stdout:', p.stdout.decode(errors='replace').strip())
    print('returncode:', p.returncode)
