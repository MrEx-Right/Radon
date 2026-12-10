"""Write bugfarm seeds (benign) and one proof-of-concept input per bug.

usage: inputs.py <outdir>   ->  <outdir>/seeds/*, <outdir>/pocs/B01..B20
"""
import os
import sys


def rec(t, payload):
    return t.encode() + bytes([len(payload)]) + payload


def doc(*recs):
    return b"RN" + b"".join(recs)


SEEDS = {
    "basic": doc(rec("S", b"abcd"), rec("W", b"\x03"), rec("N", b"a\x00")),
    "buffers": doc(rec("H", b"xy\x00"), rec("R", b"\x02"), rec("G", b"\x00\x02hi"),
                   rec("K", b"\x01\x02")),
    "nodes": doc(rec("n", b"\x01"), rec("w", b"\x01\x05"), rec("I", b"\x00\x04"),
                 rec("C", b"cabc")),
}

POCS = {
    1: doc(rec("S", b"A" * 20)),
    2: doc(rec("H", b"abc")),
    3: doc(rec("R", b"\x08")),
    4: doc(rec("U", b"XY")),
    5: doc(rec("D", b"\xff\x01\x01\x00")),
    6: doc(rec("N", b"z")),
    7: doc(rec("I", b"\x40\x00")),
    8: doc(rec("G", b"\x1e\x04abcd")),
    9: doc(rec("K", b"\xff\x00")),
    10: doc(rec("F", b"!?")),
    11: doc(rec("C", b"c" + b"A" * 19)),
    12: doc(rec("L", b"\xff\xf0LEN!ab")),
    13: doc(rec("n", b"\x02"), rec("x", b"\x02"), rec("w", b"\x02\x07")),
    14: doc(rec("V", b"VLA\x01\x80\x00\x00")),
    15: doc(rec("Z", b"ZZ\x01\x01")),
    16: doc(rec("W", b"\x00")),
    17: doc(rec("P", b"PL\x00\x00")),
    18: doc(rec("Q", b"\x00\x01\xa5")),
    19: doc(rec("E", b'STR"\\u')),
    20: doc(rec("T", b"SYNC\x05\x01\x01")),
}

out = sys.argv[1]
for sub, items in (("seeds", SEEDS.items()), ("pocs", ((f"B{k:02d}", v) for k, v in POCS.items()))):
    os.makedirs(os.path.join(out, sub), exist_ok=True)
    for name, data in items:
        with open(os.path.join(out, sub, name), "wb") as fh:
            fh.write(data)
