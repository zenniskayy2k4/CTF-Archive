import numpy as np, cv2
def numbox(c):
    occ=(c.sum(0)>0).astype(int)
    def find_gap(lo,hi,minlen):
        best=None;x=lo
        while x<hi:
            if occ[x]==0:
                j=x
                while j<hi and occ[j]==0: j+=1
                if j-x>=minlen: best=(x,j)
                x=j
            else:x+=1
        return best
    g1=find_gap(95,140,4); g2=find_gap(178,212,5)
    if g1 is None or g2 is None: return None
    return g1[1],g2[0]
def cuts4(c,L,R):
    ink=c[:,L:R].sum(0).astype(float); W=R-L; step=W/4.0; res=[L]
    for k in range(1,4):
        center=int(round(k*step)); lo=max(1,center-4); hi=min(W-1,center+4)
        res.append(L+lo+int(np.argmin(ink[lo:hi+1])))
    res.append(R); return res
def digit_imgs(c):
    nb=numbox(c)
    if nb is None: return None
    L,R=nb; cs=cuts4(c,L,R); out=[]
    for k in range(4):
        sub=c[:,cs[k]:cs[k+1]]; ys,xs=np.where(sub>0)
        if len(xs)<3: return None
        g=sub[ys.min():ys.max()+1,xs.min():xs.max()+1]
        out.append(cv2.resize(g.astype(np.float32),(24,24)))
    return out
