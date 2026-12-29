const ab = new ArrayBuffer(8);
const f64 = new Float64Array(ab);
const u64 = new BigUint64Array(ab);

function ftoi(x) {
    f64[0] = x;
    return u64[0];
}

function itof(x) {
    u64[0] = x;
    return f64[0];
}

function hex(x) {
    return "0x" + x.toString(16).padStart(16, "0");
}

let af = new AcroForm();

for (let i = 0; i < 8; i++) {
    af.addField(i + 0.25);
}

try {
    af.reset(function(i, v) {
        if (i === 0) {
            af.resize(0x80);
        }

        if (i < 80) {
            print(i + " " + hex(ftoi(v)) + " " + v);
        }

        if (i === 80) {
            throw "stop";
        }
    });
} catch (e) {
    print("caught " + e);
}

print("fieldCount " + af.fieldCount());