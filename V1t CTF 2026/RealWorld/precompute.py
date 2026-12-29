import numpy as np, cv2
from PIL import Image
N=2400
out=np.zeros((N,72,500),np.uint8)
for idx in range(N):
    a=np.array(Image.open(f'phase1/frames/frame_{idx:04d}.png').convert('L'))
    bw=(a<128).astype(np.uint8)
    op=cv2.morphologyEx(bw,cv2.MORPH_OPEN,np.ones((3,3),np.uint8))
    n,lab,stats,_=cv2.connectedComponentsWithStats(op,8)
    o=np.zeros_like(op)
    for i in range(1,n):
        if stats[i,cv2.CC_STAT_AREA]>=15: o[lab==i]=1
    out[idx]=o
    if idx%400==0: print(idx,flush=True)
np.save('clean_all.npy',out)
print('DONE',out.shape)
