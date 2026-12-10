import struct, sys, pefile
SRC, DST = sys.argv[1], sys.argv[2]
d = bytearray(open(SRC,'rb').read())
pe = pefile.PE(SRC); base = pe.OPTIONAL_HEADER.ImageBase; text = pe.sections[0]
va2off = lambda va: text.PointerToRawData + (va - base - text.VirtualAddress)
rel = lambda end, tgt: struct.pack('<i', tgt - end)
P32 = lambda v: struct.pack('<I', v)
T, G, D = 0x63bf00, 0x63bf04, 0x63bf08   # T parity, G "inside gameplay loop", D "this iteration is draw-only"
for a in (T,G,D): assert bytes(d).count(P32(a)) == 0, hex(a)

def asm(start, parts):
    out = b""
    for p in parts:
        if isinstance(p, tuple):
            op, tgt = p; out += (b"\xe9" if op=="jmp" else b"\xe8") + rel(start+len(out)+5, tgt)
        else: out += p
    return out

C1, S2, S3, S4, S5, C2, C3 = 0x47d260, 0x47d2a0, 0x47d2c0, 0x47d2e0, 0x47d300, 0x47d320, 0x47d360
S6, S7, S8, S9 = 0x47d380, 0x47d3a0, 0x47d3c0, 0x47d3e0
S10 = 0x47d400
PL = 0x4d14f4

# cave 1: replaces 'call 0x45baa0' (input) at the top of game_tick; decides draw-only vs logic and sets D
c1 = asm(C1, [
    b"\xc6\x05"+P32(D)+b"\x00",     # mov byte [D],0
    b"\x80\x3d"+P32(G)+b"\x00",     # cmp byte [G],0
    b"\x74\x15",                    # je .orig
    b"\x80\x35"+P32(T)+b"\x01",     # xor byte [T],1
    b"\x75\x0c",                    # jnz .orig       (T==1 -> logic frame)
    b"\xc6\x05"+P32(D)+b"\x01",     # mov byte [D],1  (draw-only frame)
    ("jmp", 0x4011c6),              #   skip the input call
    # .orig:
    ("call", 0x45baa0),
    ("jmp", 0x4011c6),
]); assert len(c1) == 47, len(c1)

def skipcave(start, func, resume):
    c = asm(start, [b"\x80\x3d"+P32(D)+b"\x00", b"\x75\x05", ("call", func), ("jmp", resume)])
    assert len(c) == 19; return c
s2 = skipcave(S2, 0x427100, 0x4011ee)   # sound-buffer service
s3 = skipcave(S3, 0x4265b0, 0x4011f3)   # music/stream state machine
s4 = skipcave(S4, 0x406e90, 0x4011f8)
s5 = skipcave(S5, 0x45ac40, 0x401259)   # entity update (the world step)

s6 = skipcave(S6, 0x460f20, 0x460fb8)   # v4a: screen fade step (reverse)
s7 = skipcave(S7, 0x460ec0, 0x460fc3)   # v4a: screen fade step (forward)

def viewskip(start, func, resume):
    c = asm(start, [b"\x80\x3d"+P32(D)+b"\x00", b"\x74\x09",              # D==0 -> do
                    b"\x80\x3d"+P32(PL)+b"\x01", b"\x74\x05",              # draw-only and 1 player -> skip
                    ("call", func), ("jmp", resume)])
    assert len(c) == 28, len(c); return c
s8 = viewskip(S8, 0x459a10, 0x401203)   # v4b: clear-flags pass
s9 = viewskip(S9, 0x459ac0, 0x40124d)   # v4b: view/visibility setup (incl. camera follow)

# v4c: HUD overlay 'pending' flag 0x4d0c74 is set in update and cleared by FUN_00454e20 when drawn.
# Keep it set on gameplay LOGIC iterations (G=1,D=0) so the draw-only iteration draws it again; it clears it then.
FLAG = 0x4d0c74
s10 = asm(S10, [b"\x80\x3d"+P32(G)+b"\x00", b"\x74\x0e",
                b"\x80\x3d"+P32(D)+b"\x00", b"\x75\x05",
                ("jmp", 0x454e50),
                b"\x88\x1d"+P32(FLAG), ("jmp", 0x454e50)])
assert len(s10) == 34, len(s10)


import subprocess, re
BLOB = 0x47d400
subprocess.check_call(["bash", "interp/link.sh", hex(BLOB)])
blob = open("interp/interp.bin","rb").read()
sym = {m.group(2): int(m.group(1),16) for m in re.finditer(r"([0-9a-f]+) T (\w+)", open("interp/interp.sym").read())}
assert BLOB + len(blob) <= 0x47d900, hex(BLOB+len(blob))
S5N, S11 = 0x47d920, 0x47d960
s5n = asm(S5N, [b"\x80\x3d"+P32(D)+b"\x00", b"\x75\x13",                    # draw-only -> skip update
                b"\x80\x3d"+P32(G)+b"\x00", b"\x74\x05", ("call", sym["interp_save"]),   # gameplay logic iteration: snapshot
                ("call", 0x45ac40), ("jmp", 0x401259)])
assert len(s5n) == 33
s11 = asm(S11, [b"\x80\x3d"+P32(G)+b"\x00", b"\x74\x26",
                b"\x80\x3d"+P32(D)+b"\x00", b"\x75\x1d",
                b"\x80\x3d"+P32(PL)+b"\x01", b"\x75\x14",
                ("call", sym["interp_apply"]), ("call", 0x401380), ("call", sym["interp_restore"]), ("jmp", 0x4012c3),
                ("call", 0x401380), ("jmp", 0x4012c3)])
assert len(s11) == 57, len(s11)

c2 = asm(C2, [
    b"\x80\x3d"+P32(G)+b"\x00", b"\x74\x24",       # G==0 -> .do_orig
    b"\x80\x3d"+P32(D)+b"\x00", b"\x74\x0a",       # D==0 (logic) -> .do_gated
    b"\xb8\x01\x00\x00\x00", ("jmp", 0x401357),    # draw-only: skip handler, eax=1
    b"\xc6\x05"+P32(G)+b"\x00", ("call", 0x401490), ("jmp", 0x401357),   # .do_gated
    ("call", 0x401490), ("jmp", 0x401357),                              # .do_orig
]); assert len(c2) == 55, len(c2)

c3 = asm(C3, [b"\xc6\x05"+P32(G)+b"\x01", ("call", 0x4011c0), b"\xc6\x05"+P32(G)+b"\x00", b"\xc3"])
assert len(c3) == 20

def hij(va, old, cave): return (va2off(va), bytes.fromhex(old), b"\xe9"+rel(va+5, cave))
patches = [
 (0x7e628, bytes.fromhex("8988083d"), bytes.fromhex("8988883c"), "scheduler period 1/30 -> 1/60"),
 (va2off(C1), b"\0"*47, c1, "cave 1 (entry decision)"),
 (va2off(S2), b"\0"*19, s2, "skip-cave: sound service 0x427100"),
 (va2off(S3), b"\0"*19, s3, "skip-cave: stream state machine 0x4265b0"),
 (va2off(S4), b"\0"*19, s4, "skip-cave: 0x406e90"),
 (va2off(BLOB), b"\0"*len(blob), blob, "interpolation code blob"),
 (va2off(S5N), b"\0"*33, s5n, "update gate + snapshot cave (v5a)"),
 (va2off(S11), b"\0"*57, s11, "render hook cave (v5a)"),
 (va2off(C2), b"\0"*55, c2, "cave 2 (menu/pause handler)"),
 (va2off(S8), b"\0"*28, s8, "view-skip cave: 0x459a10 (v4b)"),
 (va2off(S9), b"\0"*28, s9, "view-skip cave: 0x459ac0 (v4b)"),
 (va2off(S6), b"\0"*19, s6, "skip-cave: fade step 0x460f20 (v4a)"),
 (va2off(S7), b"\0"*19, s7, "skip-cave: fade step 0x460ec0 (v4a)"),
 (va2off(C3), b"\0"*20, c3, "cave 3 (gameplay-loop wrapper)"),
]
for va, old, cave, desc in ((0x4011c1,"e8daa80500",C1,"hijack: input call -> cave 1"),(0x4011e9,"e8125f0200",S2,"hijack: 0x427100 call"),
        (0x4011ee,"e8bd530200",S3,"hijack: 0x4265b0 call"),(0x4011f3,"e8985c0000",S4,"hijack: 0x406e90 call"),
        (0x401254,"e8e7990500",S5N,"hijack: 0x45ac40 call"),(0x401352,"e839010000",C2,"hijack: 0x401490 call")):
    o, ob, nb = hij(va, old, cave); patches.append((o, ob, nb, desc))
for va, old, cave, desc in ((0x460fb3,"e868ffffff",S6,"hijack: fade step call 0x460f20"),(0x460fbe,"e8fdfeffff",S7,"hijack: fade step call 0x460ec0")):
    o, ob, nb = hij(va, old, cave); patches.append((o, ob, nb, desc))
for va, old, cave, desc in ((0x4011fe,"e80d880500",S8,"hijack: 0x459a10 call"),(0x401248,"e873880500",S9,"hijack: 0x459ac0 call (single-player loop)")):
    o, ob, nb = hij(va, old, cave); patches.append((o, ob, nb, desc))
patches.append((va2off(0x4012be), bytes.fromhex("e8bd000000"), b"\xe9"+rel(0x4012c3, S11), "hijack: render call (single-player) -> cave"))
patches.append((va2off(0x4018d0), bytes.fromhex("e82b320100"), b"\xe8"+rel(0x4018d5, sym["interp_stamp"]), "frame stamp: GetTickCount -> counter"))
patches.append((va2off(0x4143ef), bytes.fromhex("e8cccdfeff"), b"\xe8"+rel(0x4143ef+5, C3), "hijack: gameplay-loop call -> wrapper"))
for off, old, new, desc in patches:
    assert bytes(d[off:off+len(old)]) == old, f"unexpected bytes at {off:#x} ({desc})"
    d[off:off+len(new)] = new; print(f"{desc:45s} file {off:#x} ({len(new)} bytes)")
open(DST,'wb').write(d); print("wrote", DST)
