import numpy as np, cv2, torch, torch.nn as nn, sys, time
sys.path.insert(0,'.'); from seglib import numbox
C=np.load('clean_all.npy'); N=len(C)
DEV='cpu'
class Net(nn.Module):
    def __init__(s,nc=10):
        super().__init__()
        s.c=nn.Sequential(nn.Conv2d(1,32,3,padding=1),nn.ReLU(),nn.MaxPool2d(2),
            nn.Conv2d(32,64,3,padding=1),nn.ReLU(),nn.MaxPool2d(2),
            nn.Conv2d(64,96,3,padding=1),nn.ReLU(),nn.AdaptiveAvgPool2d(1))
        s.f=nn.Linear(96,nc)
    def forward(s,x): return s.f(s.c(x).flatten(1))
def cropimg(c,a,b):
    sub=c[:,a:b]; ys,xs=np.where(sub>0)
    if len(xs)<2: return None
    g=sub[ys.min():ys.max()+1,xs.min():xs.max()+1]
    return cv2.resize(g.astype(np.float32),(24,24))
def intervals(L,R,wmin=10,wmax=22):
    iv=[]
    for a in range(L,R):
        for b in range(a+wmin,min(a+wmax,R)+1):
            iv.append((a,b))
    return iv
def dp_segment(scoremat, iv, L,R, kcount):
    # scoremat: dict (a,b)->(score,label). find path L=p0<...<pk=R with k glyphs max sum
    from collections import defaultdict
    byA=defaultdict(list)
    for (a,b) in iv:
        byA[a].append(b)
    NEG=-1e9
    # dp[k][pos]=best score reaching boundary pos using k glyphs
    import functools
    dp={}; 
    dp[(0,L)]=(0.0,None)
    for k in range(kcount):
        nd={}
        for (kk,pos),(sc,par) in dp.items():
            if kk!=k: continue
            for b in byA.get(pos,[]):
                s2=scoremat.get((pos,b))
                if s2 is None: continue
                ns=sc+s2[0]
                key=(k+1,b)
                if key not in nd or ns>nd[key][0]:
                    nd[key]=(ns,(pos,k))
        dp.update(nd)
    # require final boundary near R
    best=None
    for (kk,pos),(sc,par) in dp.items():
        if kk==kcount and abs(pos-R)<=1:
            if best is None or sc>best[0]: best=(sc,pos)
    if best is None: return None
    # backtrack
    path=[]; pos=best[1]; k=kcount
    while k>0:
        # find predecessor
        sc,par=dp[(k,pos)]; ppos,_=par
        path.append((ppos,pos)); pos=ppos; k-=1
    path.reverse()
    return path

def classify_intervals(net,c,iv):
    crops=[]; valid=[]
    for (a,b) in iv:
        g=cropimg(c,a,b)
        if g is not None: crops.append(g); valid.append((a,b))
    if not crops: return {}
    arr=torch.tensor(np.array(crops)[:,None])
    with torch.no_grad():
        pr=torch.softmax(net(arr),1)
        sc,lb=pr.max(1)
    return {valid[i]:(float(sc[i]),int(lb[i])) for i in range(len(valid))}

def read_number(net,idx):
    nb=numbox(C[idx])
    if nb is None: return None
    L,R=nb
    iv=intervals(L,R)
    sm=classify_intervals(net,C[idx],iv)
    path=dp_segment(sm,list(sm.keys()),L,R,4)
    if path is None: return None
    labs=[sm[(a,b)][1] for (a,b) in path]
    crops=[cropimg(C[idx],a,b) for (a,b) in path]
    return labs,crops

# init net from existing
net=Net(10); 
try:
    sd=torch.load('digitcnn.pt'); 
    # adapt conv widths differ; just train fresh
except: pass
# initial training data from min-ink (rs_X/rs_Y if exist) else seglib
import os
if os.path.exists('rs_X.npy'):
    X=np.load('rs_X.npy'); Y=np.load('rs_Y.npy')
else:
    from seglib import digit_imgs
    X=[];Y=[]
    for idx in range(N):
        im=digit_imgs(C[idx])
        if im is None: continue
        for d,g in zip([int(x) for x in f'{idx:04d}'],im): X.append(g);Y.append(d)
    X=np.array(X);Y=np.array(Y)
def train(net,X,Y,ep=15):
    X=np.array(X)[:,None].astype(np.float32);Y=np.array(Y)
    Xt=torch.tensor(X);Yt=torch.tensor(Y)
    opt=torch.optim.Adam(net.parameters(),1e-3);lf=nn.CrossEntropyLoss()
    n=len(X)
    for e in range(ep):
        net.train();idx=torch.randperm(n)
        for i in range(0,n,256):
            b=idx[i:i+256];opt.zero_grad();lf(net(Xt[b]),Yt[b]).backward();opt.step()
train(net,X,Y,15)
for it in range(4):
    t=time.time()
    ok=tot=perfect=0; newX=[];newY=[]
    for idx in range(N):
        r=read_number(net,idx)
        if r is None: continue
        labs,crops=r; digs=[int(x) for x in f'{idx:04d}']
        for a,b,g in zip(labs,digs,crops):
            tot+=1; ok+=(a==b)
            if g is not None: newX.append(g);newY.append(b)
        perfect+=(labs==digs)
    print(f'iter{it} digit {ok/tot:.4f} perfect {perfect}/{N} time {time.time()-t:.0f}s',flush=True)
    train(net,newX,newY,15)
torch.save(net.state_dict(),'glyphnet.pt')
print('saved')
