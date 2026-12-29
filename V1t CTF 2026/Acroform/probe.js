function log(...x) { print(...x); }

let f = new AcroForm();

log("AcroForm proto:", Object.getOwnPropertyNames(AcroForm.prototype));

for (let i = 0; i < 8; i++) {
    f.addField(i + 0.25);
}

log("count before =", f.fieldCount());

f.calcAlloc(8);
let a = new Float64Array(8);
for (let i = 0; i < a.length; i++) a[i] = i + 0.5;
f.calcStore(a);

let b = new Float64Array(8);
f.calcLoad(b);
log("calc before =", Array.from(b).join(","));

f.reset(function(i, v) {
    log("reset cb", i, v);

    if (i === 0) {
        log("re-enter: resize");
        f.resize(0x100);
    }

    return 13.37 + i;
});

log("count after =", f.fieldCount());

let c = new Float64Array(16);
f.calcLoad(c);
log("calc after =", Array.from(c).join(","));