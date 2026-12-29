#!/usr/bin/env python3
"""DodecaCrypt Solver v2 — run with --debug for raw API output"""

import requests, time, sys
URL = "https://dodecacrypt-949351df.challenges.bsidessf.net/api/encrypt"
DEBUG = "--debug" in sys.argv

FACE_INDICES = [7, 3, 10, 5, 11, 6]  # front faces at ax=45°

PALETTE = {
    "purple":(160,0,240),"lavender":(220,180,240),"yellow":(240,220,20),
    "darkred":(120,0,0),"lime":(180,240,0),"mint":(160,240,180),
    "crimson":(220,20,60),"peach":(240,200,160),"magenta":(220,40,220),
    "navy":(0,0,100),"cyan":(60,240,240),"dkgreen":(60,160,80),
}

FLAG_PATTERNS = [
    ["mint","peach","darkred","crimson","yellow","navy"],
    ["lime","navy","crimson","magenta","purple","lavender"],
    ["lavender","cyan","dkgreen","magenta","purple","lime"],
    ["purple","crimson","lime","peach","lavender","dkgreen"],
    ["cyan","magenta","yellow","lavender","darkred","dkgreen"],
    ["purple","crimson","lime","peach","lavender","dkgreen"],
    ["yellow","navy","mint","magenta","darkred","cyan"],
    ["yellow","cyan","darkred","magenta","mint","navy"],
    ["purple","lime","lavender","crimson","dkgreen","peach"],
    ["purple","lavender","lime","dkgreen","crimson","peach"],
    ["peach","crimson","mint","purple","darkred","dkgreen"],
    ["magenta","lavender","lime","cyan","navy","yellow"],
    ["cyan","yellow","magenta","darkred","lavender","dkgreen"],
    ["cyan","darkred","dkgreen","yellow","lavender","magenta"],
    ["darkred","peach","mint","dkgreen","yellow","cyan"],
    ["lavender","lime","purple","magenta","dkgreen","cyan"],
    ["mint","darkred","peach","yellow","crimson","navy"],
    ["yellow","darkred","mint","cyan","navy","magenta"],
    ["crimson","peach","purple","mint","lime","navy"],
    ["lime","lavender","magenta","purple","navy","crimson"],
    ["lime","crimson","purple","navy","lavender","magenta"],
    ["magenta","cyan","yellow","lavender","navy","lime"],
    ["mint","darkred","yellow","peach","navy","crimson"],
    ["darkred","cyan","yellow","dkgreen","mint","peach"],
    ["mint","yellow","darkred","navy","peach","crimson"],
    ["purple","lavender","lime","dkgreen","crimson","peach"],
]

# Extended CSS named color table
CSS_NAMED = {
    "red":(255,0,0),"green":(0,128,0),"blue":(0,0,255),
    "black":(0,0,0),"white":(255,255,255),"yellow":(255,255,0),
    "cyan":(0,255,255),"aqua":(0,255,255),"magenta":(255,0,255),
    "fuchsia":(255,0,255),"purple":(128,0,128),"navy":(0,0,128),
    "lime":(0,255,0),"crimson":(220,20,60),"darkred":(139,0,0),
    "teal":(0,128,128),"maroon":(128,0,0),"olive":(128,128,0),
    "orange":(255,165,0),"pink":(255,192,203),"violet":(238,130,238),
    "indigo":(75,0,130),"gold":(255,215,0),"coral":(255,127,80),
    "salmon":(250,128,114),"tan":(210,180,140),"lavender":(230,230,250),
    "turquoise":(64,224,208),"orchid":(218,112,214),"plum":(221,160,221),
    "chartreuse":(127,255,0),"springgreen":(0,255,127),
    "blueviolet":(138,43,226),"mediumorchid":(186,85,211),
    "hotpink":(255,105,180),"deeppink":(255,20,147),
    "palegreen":(152,251,152),"limegreen":(50,205,50),
    "seagreen":(46,139,87),"mediumseagreen":(60,179,113),
    "aquamarine":(127,255,212),"cadetblue":(95,158,160),
    "steelblue":(70,130,180),"skyblue":(135,206,235),
    "peachpuff":(255,218,185),"wheat":(245,222,179),
    "chocolate":(210,105,30),"firebrick":(178,34,34),
    "tomato":(255,99,71),"orangered":(255,69,0),
    "darkorange":(255,140,0),"goldenrod":(218,165,32),
    "yellowgreen":(154,205,50),"forestgreen":(34,139,34),
    "darkgreen":(0,100,0),"mediumturquoise":(72,209,204),
    "darkcyan":(0,139,139),"darkturquoise":(0,206,209),
    "deepskyblue":(0,191,255),"cornflowerblue":(100,149,237),
    "mediumblue":(0,0,205),"midnightblue":(25,25,112),
    "darkblue":(0,0,139),"royalblue":(65,105,225),
    "mediumvioletred":(199,21,133),"palevioletred":(219,112,147),
    "lightcoral":(240,128,128),"indianred":(205,92,92),
    "mediumpurple":(147,112,219),"slateblue":(106,90,205),
    "gray":(128,128,128),"grey":(128,128,128),"silver":(192,192,192),
    "dimgray":(105,105,105),"lightgray":(211,211,211),
    "mistyrose":(255,228,225),"bisque":(255,228,196),
    "navajowhite":(255,222,173),"moccasin":(255,228,181),
    "burlywood":(222,184,135),"peru":(205,133,63),
    "saddlebrown":(139,69,19),"sienna":(160,82,45),
    "rosybrown":(188,143,143),"darkkhaki":(189,183,107),
    "khaki":(240,230,140),"palegoldenrod":(238,232,170),
    "beige":(245,245,220),"linen":(250,240,230),
    "oldlace":(253,245,230),"floralwhite":(255,250,240),
    "ivory":(255,255,240),"lightyellow":(255,255,224),
    "lemonchiffon":(255,250,205),"cornsilk":(255,248,220),
    "honeydew":(240,255,240),"mintcream":(245,255,250),
    "aliceblue":(240,248,255),"lavenderblush":(255,240,245),
    "snow":(255,250,250),"whitesmoke":(245,245,245),
    "gainsboro":(220,220,220),"lightslategray":(119,136,153),
    "slategray":(112,128,144),"darkgray":(169,169,169),
    "lightgreen":(144,238,144),"paleturquoise":(175,238,238),
    "powderblue":(176,224,230),"lightblue":(173,216,230),
    "lightskyblue":(135,206,250),"lightsteelblue":(176,196,222),
    "lightcyan":(224,255,255),"lightpink":(255,182,193),
    "papayawhip":(255,239,213),"blanchedalmond":(255,235,205),
    "antiquewhite":(250,235,215),"darksalmon":(233,150,122),
    "lightsalmon":(255,160,122),"darkseagreen":(143,188,143),
    "darkslategray":(47,79,79),"darkslategrey":(47,79,79),
    "darkviolet":(148,0,211),"darkorchid":(153,50,204),
    "darkmagenta":(139,0,139),"rebeccapurple":(102,51,153),
    "thistle":(216,191,216),
}

def css_to_rgb(css:str):
    css=css.strip()
    if css.startswith("#"):
        if len(css)==7: return(int(css[1:3],16),int(css[3:5],16),int(css[5:7],16))
        if len(css)==4: return(int(css[1]*2,16),int(css[2]*2,16),int(css[3]*2,16))
    if css.startswith("rgb("):
        p=css[4:-1].split(","); return tuple(int(x.strip()) for x in p)
    if css.startswith("rgba("):
        p=css[5:-1].split(","); return tuple(int(x.strip()) for x in p[:3])
    if css.startswith("hsl("):
        # Convert HSL to RGB
        p=css[4:-1].replace("%","").split(",")
        h,s,l=float(p[0])/360,float(p[1])/100,float(p[2])/100
        if s==0: v=int(l*255); return(v,v,v)
        def hue2rgb(p,q,t):
            if t<0:t+=1
            if t>1:t-=1
            if t<1/6:return p+(q-p)*6*t
            if t<1/2:return q
            if t<2/3:return p+(q-p)*(2/3-t)*6
            return p
        q=l*(1+s) if l<0.5 else l+s-l*s
        p2=2*l-q
        return(int(hue2rgb(p2,q,h+1/3)*255),int(hue2rgb(p2,q,h)*255),int(hue2rgb(p2,q,h-1/3)*255))
    return CSS_NAMED.get(css.lower())

def nearest_color(css:str)->str:
    rgb=css_to_rgb(css)
    if rgb is None: return f"?({css[:20]})"
    best,bd="?",float("inf")
    for n,(r,g,b) in PALETTE.items():
        d=(rgb[0]-r)**2+(rgb[1]-g)**2+(rgb[2]-b)**2
        if d<bd: bd,best=d,n
    if bd>8000: return f"{best}!({int(bd**0.5)})"  # warn if > ~89 distance
    return best

def get_sig(c12)->tuple: return tuple(nearest_color(c12[fi]) for fi in FACE_INDICES)

def call(key,msg):
    r=requests.post(URL,json={"key":key,"message":msg},timeout=15)
    r.raise_for_status()
    return r.json()

def solve(key, chars):
    data0=call(key,"A")
    sk=data0.get("sanitized_key","?")
    print(f"  Server sees key='{sk}'")
    
    sig_map={}
    rejected=[]
    for ch in chars:
        try:
            d=call(key,ch)
            doc=d.get("dodecahedra",[])
            if not doc: rejected.append(ch); continue
            s=get_sig(doc[0])
            sig_map[s]=ch
            time.sleep(0.03)
        except Exception as e:
            rejected.append(ch)
    
    if rejected:
        print(f"  Server rejected: {''.join(rejected[:30])}")
    
    decoded=[]
    missed=0
    for i,pat in enumerate(FLAG_PATTERNS):
        s=tuple(pat)
        ch=sig_map.get(s,"?")
        decoded.append(ch)
        if ch=="?": missed+=1
    
    print(f"  Result: {''.join(decoded)}  ({missed} unknowns)")
    return "".join(decoded),missed

def main():
    print("═"*60)
    print("  DodecaCrypt Solver v2")
    print("═"*60)
    
    # Connectivity check + debug info
    try:
        d=call("SECRETKEY","A")
        c12=d.get("dodecahedra",[[]])[0]
        print(f"\n✅ API OK  sanitized_key='{d.get('sanitized_key')}'")
        print(f"   'A' with SECRETKEY → 12 colors: {c12}")
        print(f"   Signature: {get_sig(c12)}")
        print()
    except Exception as e:
        print(f"❌ API error: {e}"); return
    
    if DEBUG:
        print("--- DEBUG MODE ---")
        for key in ["","SECRETKEY","symmetric","d12","bsidessf"]:
            for ch in ["A","Z","_"]:
                try:
                    d=call(key,ch)
                    sk=d.get("sanitized_key","?")
                    sm=d.get("sanitized_message","?")
                    doc=d.get("dodecahedra",[])
                    if doc:
                        c12=doc[0]
                        print(f"key='{key}'({sk}) char='{ch}'({sm}) → {c12}")
                    else:
                        print(f"key='{key}'({sk}) char='{ch}'({sm}) → NO DODECAHEDRA")
                except Exception as e:
                    print(f"key='{key}' char='{ch}' → {e}")
        print()
    
    # All chars accepted by server (only A-Za-z based on previous test)
    chars="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    
    # Keys to try, deduplicated by what the server sanitizes them to
    KEY_CANDIDATES=[
        "","SECRETKEY","secretkey","symmetric","SYMMETRIC",
        "dodecacrypt","DODECACRYPT","d12","D12","dice","DICE",
        "bsidessf","BSIDESSF","bsidessf2025","bsidessf2026",
        "ctf","CTF","flag","FLAG","password","PASSWORD",
        "rollthedice","ROLLTHEDICE","dodecahedron","DODECAHEDRON",
        "twelve","TWELVE","crypto","CRYPTO","challenge","CHALLENGE",
        "admin","key","test","1234","diceroll","rolldie",
        "rollthediceforme","theflag","getflag","giveflag",
    ]
    
    seen_sk=set()
    best_flag,best_miss,best_key="?"*26,26,None
    
    for key in KEY_CANDIDATES:
        try:
            d=call(key,"A")
            sk=d.get("sanitized_key",key)
            if sk in seen_sk:
                print(f"Skip '{key}' → already tried '{sk}'")
                continue
            seen_sk.add(sk)
        except Exception as e:
            print(f"Skip '{key}': {e}"); continue
        
        print(f"\n🔑 Key '{key}' (sanitized: '{sk}')")
        flag,miss=solve(key,chars)
        if miss<best_miss:
            best_miss,best_flag,best_key=miss,flag,key
        if miss==0: break
        time.sleep(0.1)
    
    print("\n"+"═"*60)
    if best_miss==0:
        print(f"🏁 FLAG: CTF{{{best_flag}}}  (key='{best_key}')")
    else:
        print(f"🏁 Best: CTF{{{best_flag}}}  ({best_miss} unknowns, key='{best_key}')")
        print()
        print("Still stuck? Try:")
        print("  1. Open challenge in browser → F12 → Network tab")
        print("     Press Encrypt button → look at /api/encrypt request")  
        print("     Note: what is 'sanitized_key' in the JSON response?")
        print("  2. Run: py -3.12 solve_dodecacrypt.py --debug")
        print("     to see raw API colors")
    print("═"*60)

if __name__=="__main__":
    main()