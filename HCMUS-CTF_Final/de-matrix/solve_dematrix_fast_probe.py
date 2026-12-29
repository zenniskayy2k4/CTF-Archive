#!/usr/bin/env python3
import socket, struct, sys, time, itertools, math
MASK=b"\x12\x34\x56\x78"
WS_KEY="x3JJHMbDL1EzLkh9GBhXDw=="

def recvn(s,n):
    b=b''
    while len(b)<n:
        c=s.recv(n-len(b))
        if not c: raise EOFError('closed')
        b+=c
    return b

def ws_connect(host,port,timeout=5):
    s=socket.create_connection((host,int(port)),timeout=timeout); s.settimeout(timeout)
    req=("GET / HTTP/1.1\r\n"+f"Host: {host}:{port}\r\n"+"Upgrade: websocket\r\nConnection: Upgrade\r\n"+f"Sec-WebSocket-Key: {WS_KEY}\r\n"+"Sec-WebSocket-Version: 13\r\n\r\n")
    s.sendall(req.encode()); r=b''
    while b'\r\n\r\n' not in r:
        r+=s.recv(4096)
    if b' 101 ' not in r.split(b'\r\n',1)[0]: raise RuntimeError(r.decode(errors='replace'))
    return s

def send_text(s,msg):
    p=msg.encode(); n=len(p); fr=bytearray([0x81])
    if n<126: fr.append(0x80|n)
    elif n<65536: fr += bytes([0x80|126])+struct.pack('>H',n)
    else: fr += bytes([0x80|127])+struct.pack('>Q',n)
    fr += MASK + bytes(b ^ MASK[i&3] for i,b in enumerate(p)); s.sendall(fr)

def recv_frame(s,timeout=2):
    s.settimeout(timeout)
    try: b1,b2=recvn(s,2)
    except socket.timeout: return '<timeout>'
    op=b1&15; n=b2&127; masked=b2&128
    if n==126: n=struct.unpack('>H',recvn(s,2))[0]
    elif n==127: n=struct.unpack('>Q',recvn(s,8))[0]
    mask=recvn(s,4) if masked else b''; data=recvn(s,n)
    if masked: data=bytes(b ^ mask[i&3] for i,b in enumerate(data))
    if op==8: return '<close>'
    return data.decode(errors='replace')

def fmt(x,y,z): return f"pos[{x:.6f},{y:.6f},{z:.6f}]"
def interesting(r):
    if r is None: return False
    l=r.lower()
    return ('{' in r or 'flag' in l or 'ctf' in l or (r not in ('Incorrect position','Invalid','<timeout>','<close>')))

def send(s,p,idx=None):
    m=fmt(*p); send_text(s,m); r=recv_frame(s)
    if idx is not None: print(f"[{idx:05d}] {m} -> {r}")
    if interesting(r): print(f"[+] interesting {m} -> {r}"); return True,r
    return False,r

def try_list(host,port,cands):
    s=ws_connect(host,port); cnt=0
    try:
        for i,p in enumerate(cands):
            if cnt and cnt%250==0:
                s.close(); time.sleep(0.15); s=ws_connect(host,port)
            ok,r=send(s,p, i if (i<40 or interesting(r) if False else False) else None)
            cnt+=1
            if i<40 or i%500==0: print(f"[{i:05d}] {fmt(*p)} -> {r}")
            if ok: return True
    finally:
        try: s.close()
        except Exception: pass
    return False

def sun_candidates():
    # Candidates from deprojecting the bright sun/reflection in skybox.hdr.
    bases=[(25.0,1.84,13.66),(25.0,2.03,13.07),(24.5,1.87,13.39),(24.95,1.84,13.63),(25.05,1.83,13.69)]
    seen=set(); out=[]
    offsets=[-1.0,-0.5,-0.25,-0.1,0,0.1,0.25,0.5,1.0]
    for bx,by,bz in bases:
        seeds=[]
        for sx in (1,-1):
            for sz in (1,-1):
                seeds += [(sx*bx,by,sz*bz),(sx*bz,by,sz*bx)]
        # also floor/under-floor variants: server accepts y around -1 but rejects lower.
        for yfix in [None,-1.0,-0.5,0.0,0.5,1.0,1.5,2.0,2.5,3.5,4.0]:
            for x0,y0,z0 in seeds:
                if yfix is not None: y0=yfix
                for dx in offsets:
                    for dy in (offsets if yfix is None else [0]):
                        for dz in offsets:
                            p=(round(x0+dx,3),round(y0+dy,3),round(z0+dz,3))
                            if -35<=p[0]<=35 and -1.05<=p[1]<=51 and -35<=p[2]<=35 and p not in seen:
                                seen.add(p); out.append(p)
    return out

def grid_floor():
    # Last resort: scan valid under-floor / floor planes near and just outside box.
    vals=[round(-30+i*0.5,3) for i in range(121)]
    ys=[-1.0,-0.5,0.0,0.5,1.0,1.5,2.0,2.5,3.5]
    # Prioritize shell/edges first.
    out=[]; seen=set()
    for y in ys:
        for x in vals:
            for z in vals:
                edge = abs(abs(x)-25)<=2.0 or abs(abs(z)-25)<=2.0 or abs(x)<=2 and abs(z)<=2
                if not edge: continue
                p=(x,y,z)
                if p not in seen: seen.add(p); out.append(p)
    return out

if __name__=='__main__':
    if len(sys.argv)<4:
        print(f"Usage: {sys.argv[0]} HOST PORT sun|floor", file=sys.stderr); sys.exit(1)
    host,port,mode=sys.argv[1],int(sys.argv[2]),sys.argv[3]
    cands=sun_candidates() if mode=='sun' else grid_floor()
    print(f"[*] candidates={len(cands)} mode={mode} format=pos[x,y,z]")
    try_list(host,port,cands)
