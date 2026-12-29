import numpy as np, cv2, torch, torch.nn as nn, sys
sys.path.insert(0,'.'); from seglib import numbox
C=np.load('clean_all.npy'); N=len(C)
class Net(nn.Module):
    def __init__(s,nc=10):
        super().__init__()
        s.c=nn.Sequential(nn.Conv2d(1,32,3,padding=1),nn.ReLU(),nn.MaxPool2d(2),
            nn.Conv2d(32,64,3,padding=1),nn.ReLU(),nn.MaxPool2d(2),
            nn.Conv2d(64,96,3,padding=1),nn.ReLU(),nn.AdaptiveAvgPool2d(1))
        s.f=nn.Linear(96,nc)
    def forward(s,x): return s.f(s.c(x).flatten(1))
net=Net(10); net.load_state_dict(torch.load('glyphnet.pt')); net.eval()
def cropimg(c,a,b):
    sub=c[:,a:b]; ys,xs=np.where(sub>0)
    if len(xs)<2: return None
    g=sub[ys.min():ys.max()+1,xs.min():xs.max()+1]
    return cv2.resize(g.astype(np.float32),(24,24))
def hexregion(c):
    occ=(c.sum(0)>0).astype(int)
    # find '=' end ~ start of hex. Use anchor: hex is the ink cluster right of x=296.
    # determine pitch from number region
    nb=numbox(c)
    if nb is None: return None
    L,R=nb; pitch=(R-L)/4.0
    # hex start: first ink column >=298
    xs=np.where(occ[298:]>0)[0]
    if len(xs)<3: return None
    hs=298+xs[0]
    # hex end: last ink column, but ignore isolated speckle far right: take contiguous-ish
    # find last column where there is ink within 25 of previous ink
    cols=np.where(occ>0)[0]; cols=cols[cols>=hs]
    he=hs
    for x in cols:
        if x-he<=22: he=x
        else: break
    return hs,he+1,pitch
def dp_segment(net,c,L,R,k):
    iv=[]; 
    for a in range(L,R):
        for b in range(a+9,min(a+22,R)+1): iv.append((a,b))
    crops=[];valid=[]
    for (a,b) in iv:
        g=cropimg(c,a,b)
        if g is not None: crops.append(g);valid.append((a,b))
    if not crops: return None
    arr=torch.tensor(np.array(crops)[:,None])
    with torch.no_grad(): pr=torch.softmax(net(arr),1); sc,lb=pr.max(1)
    sm={valid[i]:(float(sc[i]),int(lb[i])) for i in range(len(valid))}
    from collections import defaultdict
    byA=defaultdict(list)
    for (a,b) in valid: byA[a].append(b)
    dp={(0,L):(0.0,None)}
    for kk in range(k):
        nd={}
        for (j,pos),(scv,par) in list(dp.items()):
            if j!=kk: continue
            for b in byA.get(pos,[]):
                s2=sm[(pos,b)]; ns=scv+s2[0]; key=(kk+1,b)
                if key not in nd or ns>nd[key][0]: nd[key]=(ns,(pos,kk))
        dp.update(nd)
    best=None
    for (j,pos),(scv,par) in dp.items():
        if j==k and abs(pos-R)<=1:
            if best is None or scv>best[0]: best=(scv,pos)
    if best is None: return None
    path=[];pos=best[1];kk=k
    while kk>0:
        scv,par=dp[(kk,pos)]; ppos,_=par; path.append((ppos,pos)); pos=ppos; kk-=1
    path.reverse()
    labs=[sm[(a,b)][1] for (a,b) in path]; scs=[sm[(a,b)][0] for (a,b) in path]
    return labs,scs,path
out={}
for idx in range(N):
    hr=hexregion(C[idx])
    if hr is None: continue
    hs,he,pitch=hr; width=he-hs
    k=max(3,min(6,int(round(width/pitch))))
    seg=dp_segment(net,C[idx],hs,he,k)
    if seg is None: continue
    labs,scs,path=seg
    out[idx]=(labs,scs,k,width)
    if idx<20:
        print(idx,'k',k,'labs',labs,'minconf',round(min(scs),2))
import pickle
pickle.dump(out,open('hex_digit_reads.pkl','wb'))
print('done',len(out))
