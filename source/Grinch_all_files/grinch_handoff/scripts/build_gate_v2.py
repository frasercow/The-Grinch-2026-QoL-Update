import struct, sys, pefile
SRC, DST = sys.argv[1], sys.argv[2]
d = bytearray(open(SRC,'rb').read())
pe = pefile.PE(SRC); base = pe.OPTIONAL_HEADER.ImageBase; text = pe.sections[0]
def va2off(va): return text.PointerToRawData + (va - base - text.VirtualAddress)
def rel(end_va, tgt): return struct.pack('<i', tgt - end_va)

T, G = 0x63bf00, 0x63bf04          # T: frame-parity toggle; G: "inside the main gameplay loop" flag (both in unused tail of .data page)
C1, C2, C3 = 0x47d260, 0x47d2a0, 0x47d2e0
P32 = lambda v: struct.pack('<I', v)

def build(start, parts):
    """parts: list of bytes or ('jmp'|'call', target) ; returns assembled bytes"""
    out = b""
    for p in parts:
        if isinstance(p, tuple):
            op, tgt = p
            out += (b"\xe9" if op=="jmp" else b"\xe8") + rel(start+len(out)+5, tgt)
        else: out += p
    return out

# cave 1: update gate at the top of game_tick. Only gates when G != 0; otherwise identical to original.
c1 = build(C1, [
    b"\x80\x3d"+P32(G)+b"\x00",     # cmp byte [G],0
    b"\x74\x09",                    # je .orig
    b"\x80\x35"+P32(T)+b"\x01",     # xor byte [T],1
    b"\x74\x0a",                    # jz .render_only
    # .orig:
    ("call", 0x45baa0),             # displaced original instruction
    ("jmp", 0x4011c6),
    # .render_only:
    b"\x31\xdb",                    # xor ebx,ebx
    ("jmp", 0x4012a4),
])
assert len(c1) == 35, len(c1)

# cave 2: menu/pause handler (FUN_00401490) call at the tail of game_tick
c2 = build(C2, [
    b"\x80\x3d"+P32(G)+b"\x00",     # cmp byte [G],0
    b"\x74\x24",                    # je .do_orig
    b"\x80\x3d"+P32(T)+b"\x00",     # cmp byte [T],0
    b"\x75\x0a",                    # jne .do_gated
    b"\xb8\x01\x00\x00\x00",        # mov eax,1   (draw-only frame: skip handler)
    ("jmp", 0x401357),
    # .do_gated:  (logic frame inside gameplay loop: clear G so nested load loops behave as original)
    b"\xc6\x05"+P32(G)+b"\x00",     # mov byte [G],0
    ("call", 0x401490),
    ("jmp", 0x401357),
    # .do_orig:
    ("call", 0x401490),
    ("jmp", 0x401357),
])
assert len(c2) == 55, len(c2)

# cave 3: wrapper used ONLY by the steady-state gameplay loop (state 1 of the main state machine)
c3 = build(C3, [
    b"\xc6\x05"+P32(G)+b"\x01",     # mov byte [G],1
    ("call", 0x4011c0),
    b"\xc6\x05"+P32(G)+b"\x00",     # mov byte [G],0   (does not touch eax)
    b"\xc3",                        # ret
])
assert len(c3) == 20, len(c3)

patches = [
 (0x7e628, bytes.fromhex("8988083d"), bytes.fromhex("8988883c"), "scheduler period 1/30 -> 1/60"),
 (va2off(C1), b"\x00"*len(c1), c1, "cave 1"),
 (va2off(C2), b"\x00"*len(c2), c2, "cave 2"),
 (va2off(C3), b"\x00"*len(c3), c3, "cave 3 (wrapper)"),
 (va2off(0x4011c1), bytes.fromhex("e8daa80500"), b"\xe9"+rel(0x4011c1+5, C1), "game_tick entry -> cave 1"),
 (va2off(0x401352), bytes.fromhex("e839010000"), b"\xe9"+rel(0x401352+5, C2), "game_tick tail call 0x401490 -> cave 2"),
 (va2off(0x4143ef), bytes.fromhex("e8cccdfeff"), b"\xe8"+rel(0x4143ef+5, C3), "main loop state 1: call game_tick -> call wrapper"),
]
for off, old, new, desc in patches:
    assert bytes(d[off:off+len(old)]) == old, f"unexpected bytes at {off:#x} ({desc})"
    d[off:off+len(new)] = new
    print(f"{desc:55s} file {off:#x}  ({len(new)} bytes)")
open(DST,'wb').write(d); print("wrote", DST)
