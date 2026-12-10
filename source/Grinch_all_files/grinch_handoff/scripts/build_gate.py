import struct, sys, pefile
SRC, DST = sys.argv[1], sys.argv[2]
d = bytearray(open(SRC,'rb').read())
pe = pefile.PE(SRC); base = pe.OPTIONAL_HEADER.ImageBase
text = pe.sections[0]
def va2off(va): return text.PointerToRawData + (va - base - text.VirtualAddress)
def off2va(off): return base + text.VirtualAddress + (off - text.PointerToRawData)
def rel(src_end_va, tgt_va): return struct.pack('<i', tgt_va - src_end_va)

T = 0x63bf00                    # toggle byte (unused tail of .data page)
CAVE1, CAVE2 = 0x47d260, 0x47d280
patches = []                    # (file_offset, expected_old_bytes, new_bytes, description)

# 1) frame period 1/30 -> 1/60
patches.append((0x7e628, bytes.fromhex("8988083d"), bytes.fromhex("8988883c"), "scheduler period float 1/30 -> 1/60"))

# 2) cave 1: gate the update block at the top of game_tick
c1  = b"\x80\x35" + struct.pack('<I', T) + b"\x01"          # xor byte [T],1
c1 += b"\x74\x0a"                                           # jz .render_only (+10)
a = CAVE1 + len(c1)
c1 += b"\xe8" + rel(a+5, 0x45baa0)                          # call 0x45baa0  (displaced original instruction)
a = CAVE1 + len(c1)
c1 += b"\xe9" + rel(a+5, 0x4011c6)                          # jmp 0x4011c6   (continue update block)
# .render_only:
c1 += b"\x31\xdb"                                           # xor ebx,ebx    (code at 0x4012a4 expects ebx==0)
a = CAVE1 + len(c1)
c1 += b"\xe9" + rel(a+5, 0x4012a4)                          # jmp 0x4012a4   (skip update, go to render)
assert len(c1) == 26, len(c1)

# 3) cave 2: only run the pause/menu handler (FUN_00401490) on logic frames
c2  = b"\x80\x3d" + struct.pack('<I', T) + b"\x00"          # cmp byte [T],0
c2 += b"\x75\x0a"                                           # jne .do (+10)
c2 += b"\xb8\x01\x00\x00\x00"                               # mov eax,1   (pretend it returned "continue")
a = CAVE2 + len(c2)
c2 += b"\xe9" + rel(a+5, 0x401357)                          # jmp 0x401357
# .do:
a = CAVE2 + len(c2)
c2 += b"\xe8" + rel(a+5, 0x401490)                          # call 0x401490 (displaced original)
a = CAVE2 + len(c2)
c2 += b"\xe9" + rel(a+5, 0x401357)                          # jmp 0x401357
assert len(c2) == 29, len(c2)

patches.append((va2off(CAVE1), b"\x00"*len(c1), c1, "cave 1 (update gate)"))
patches.append((va2off(CAVE2), b"\x00"*len(c2), c2, "cave 2 (menu/pause handler gate)"))

# 4) hijack the two original call sites
patches.append((va2off(0x4011c1), bytes.fromhex("e8daa80500"), b"\xe9"+rel(0x4011c1+5, CAVE1), "game_tick: call 0x45baa0 -> jmp cave1"))
patches.append((va2off(0x401352), bytes.fromhex("e839010000"), b"\xe9"+rel(0x401352+5, CAVE2), "game_tick: call 0x401490 -> jmp cave2"))

for off, old, new, desc in patches:
    assert bytes(d[off:off+len(old)]) == old, f"unexpected bytes at {off:#x} for {desc}: {bytes(d[off:off+len(old)]).hex()}"
    d[off:off+len(new)] = new
    print(f"{desc:50s} file {off:#x} VA {off2va(off) if off>=0x1000 and off<0x7e000 else off:#x}  {old.hex()} -> {new.hex()}")
open(DST,'wb').write(d)
print("wrote", DST, len(d), "bytes")
