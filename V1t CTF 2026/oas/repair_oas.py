from pathlib import Path
import struct, collections, sys
MASK=(1<<64)-1
G=0x9e3779b97f4a7c15
C1=0xbf58476d1ce4e5b9
C2=0x94d049bb133111eb
HEADER_KS=bytes.fromhex('523c779517ca728c2c1f885c44587944e311947aef44ceacb697205620ec4ec3fe73c869b246216fcfb372178d4ff419ef3502451eb8926608856d03f42cb45d')
INV_C1=pow(C1,-1,1<<64); INV_C2=pow(C2,-1,1<<64)
def fin(x):
    x&=MASK; x=((x^(x>>30))*C1)&MASK; x=((x^(x>>27))*C2)&MASK; return (x^(x>>31))&MASK
def sm(x): return fin((x+G)&MASK)
def undo(y,s):
    x=0
    for i in range(63,-1,-1):
        bit=(y>>i)&1
        if i+s<64: bit^=(x>>(i+s))&1
        x|=bit<<i
    return x&MASK
def invsm(y):
    x=undo(y,31); x=(x*INV_C2)&MASK; x=undo(x,27); x=(x*INV_C1)&MASK; x=undo(x,30); return (x-G)&MASK
def rec_ks(key):
    out=[]
    for j in range(64):
        v=fin(((((j*G)&MASK)^key)+G)&MASK)
        out.append((v^(v>>17)^(v>>41))&0xff)
    return bytes(out)
def specials(N, master):
    if N<=11: return []
    out=[]; base=master^0x554E4B5343415454
    for k in range(11):
        v=sm(base^k)%N
        while v in out: v=(v+173)%N
        out.append(v)
    return out
def make_ab(N,R,master,spec):
    A=[-1]*R; B=[-1]*R; sset=set(spec)
    for idx in range(N):
        if idx in sset: continue
        pos=sm((master^0x7265767065656c31)^idx)%R
        while A[pos]!=-1 or B[pos]!=-1: pos=(pos+0x83)%R
        A[pos]=idx
    for idx in range(len(spec)):
        pos=sm((master^0x6766325f7461696c)^idx)%R
        while A[pos]!=-1 or B[pos]!=-1: pos=(pos+0xc1)%R
        B[pos]=idx
    return A,B
def terms_for(i,N,spec,A,B,seed):
    if A[i]>=0:
        res=[A[i]]; x=A[i]+1; sset=set(spec)
        while x<N and x in sset: x+=1
        if x<N: res.append(x)
        return res,'A'
    if B[i]>=0:
        j=B[i]; return [spec[(j+t)%len(spec)] for t in range(3)],'B'
    deg=(seed&3)+2
    x=(seed+G)&MASK; res=[]
    for _ in range(deg):
        res.append(fin(x)%N); x=(x+G)&MASK
    return res,'G'
def gf2_solve(eqs, nvars):
    # eqs list (mask int, rhs bit 0/1). Returns solution bits or None.
    basis={}  # pivot -> (mask,rhs)
    for mask,rhs in eqs:
        m=mask; b=rhs
        while m:
            p=m.bit_length()-1
            if p in basis:
                m ^= basis[p][0]; b ^= basis[p][1]
            else:
                basis[p]=(m,b); break
        else:
            if b:
                # inconsistent, ignore this equation (works for rare bad generic)
                continue
    sol=0
    # back substitute pivots low to high? basis masks have pivot highest. Solve with free vars=0.
    for p in sorted(basis):
        pass
    # Do descending pivots: variable p = rhs xor known higher vars; higher vars may already set when iterating ascending? pivot highest, dependencies lower only after elimination? Actually p=highest bit, mask has lower bits.
    solbits=[0]*nvars
    for p in sorted(basis):
        m,b=basis[p]
        v=b
        mm=m & ~(1<<p)
        while mm:
            q=(mm & -mm).bit_length()-1
            v ^= solbits[q]
            mm &= mm-1
        solbits[p]=v
    return solbits, len(basis)

def main(inp,outp):
    b=bytearray(Path(inp).read_bytes())
    L=len(b); N=(L-5960)//328; R=3*N+67; sys_len=64*(N+1)
    rec=b[sys_len:]
    header=bytes(x^y for x,y in zip(b[:64],HEADER_KS))
    hq=list(struct.unpack('<8Q', header))
    qcc0=hq[3]^sm(0x47d3e2a91cb8056f ^ hq[2])
    qcc8=hq[4]^sm(0xd819ab344ce60771 ^ hq[1] ^ hq[3])
    seed0=struct.unpack_from('<Q',rec,0)[0]; master=invsm(seed0)^0x63617073756c6533
    print(f'N={N} R={R} qcc0={qcc0:016x} qcc8={qcc8:016x} master={master:016x} check={qcc0^qcc8==master}')
    spec=specials(N,master); A,B=make_ab(N,R,master,spec)
    chunks=[bytearray(b[64+i*64:64+(i+1)*64]) for i in range(N)]
    unknown=[set() for _ in range(64)]
    # mark long zero-runs in systematic area as erasures
    holes=[]; i=0
    while i<sys_len:
        if b[i]==0:
            j=i
            while j<sys_len and b[j]==0: j+=1
            if j-i>=16:
                holes.append((i,j-i))
                for off in range(max(i,64),min(j,sys_len)):
                    ci=(off-64)//64; bi=(off-64)%64
                    unknown[bi].add(ci)
            i=j
        else: i+=1
    print('holes',len(holes),'unknown bytes',sum(len(s) for s in unknown))
    # variable maps per byte offset
    solved_total=0
    all_records=[]
    typecnt=collections.Counter()
    for ri in range(R):
        seed,q2,q3=struct.unpack_from('<QQQ',rec,ri*88)
        deg=q2^sm(seed)
        terms,typ=terms_for(ri,N,spec,A,B,seed)
        if typ=='G' and deg>=4:
            # less reliable from reverse; skip, A/B + deg2/3 are enough
            continue
        ks=rec_ks(qcc8^seed^q3)
        payload=bytes(rec[ri*88+24+j]^ks[j] for j in range(64))
        all_records.append((terms,payload,typ,deg))
        typecnt[(typ,deg)]+=1
    print('using records',len(all_records),typecnt)
    for bi in range(64):
        vars_sorted=sorted(unknown[bi])
        if not vars_sorted: continue
        vid={c:k for k,c in enumerate(vars_sorted)}
        eqs=[]
        for terms,payload,typ,deg in all_records:
            rhs=payload[bi]
            mask=0
            for t in terms:
                if t in vid:
                    mask ^= 1<<vid[t]
                else:
                    rhs ^= chunks[t][bi]
            # add each bit as GF(2) equation
            for bit in range(8):
                eqs.append((mask, (rhs>>bit)&1))
        solbits,rank=gf2_solve(eqs, len(vars_sorted))
        # Need solve 8 bitplanes separately, but gf2_solve above mixed all bit eqs same vars! Wrong.
        # We'll solve per bit below.
        vals=[0]*len(vars_sorted)
        ranks=[]
        for bit in range(8):
            eqbit=[]
            for terms,payload,typ,deg in all_records:
                rhs=(payload[bi]>>bit)&1
                mask=0
                for t in terms:
                    if t in vid: mask ^= 1<<vid[t]
                    else: rhs ^= (chunks[t][bi]>>bit)&1
                eqbit.append((mask,rhs))
            sol,rank=gf2_solve(eqbit,len(vars_sorted)); ranks.append(rank)
            for k,sb in enumerate(sol): vals[k] |= sb<<bit
        for c,k in vid.items():
            chunks[c][bi]=vals[k]; solved_total+=1
        # print progress for low rank
        if min(ranks)<len(vars_sorted): print('byte',bi,'vars',len(vars_sorted),'ranks',ranks)
    print('solved bytes',solved_total)
    # write reconstructed systematic area
    for i,c in enumerate(chunks):
        b[64+i*64:64+(i+1)*64]=c
    Path(outp).write_bytes(b)
    # verify remaining long zero-runs in sys area
    rem=[];i=0
    while i<sys_len:
        if b[i]==0:
            j=i
            while j<sys_len and b[j]==0:j+=1
            if j-i>=16: rem.append((i,j-i))
            i=j
        else: i+=1
    print('remaining long zeros in sys',len(rem),rem[:10])
if __name__=='__main__': main(sys.argv[1],sys.argv[2])
