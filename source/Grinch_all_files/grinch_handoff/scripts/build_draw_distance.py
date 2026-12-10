"""Draw distance: scale the per-entity cull distance (entity+0x76) by a factor.
Base: builds/current/TheGrinch_borderlessMenu_TEST.exe (SHA-256 240312744d...df403).
Hook 1 @0x459f6f (6 bytes: mov ecx,[esi]; cmp ecx,eax; jbe 0x459f85) -> jmp cave1 @0x47D600.
  eax holds the limit (both load branches join here); cave1 multiplies it, redoes the compare.
Hook 2 @0x45a072 (6 bytes: mov ax,[ebx+0x76]; sub ecx,eax) -> jmp cave2 @0x47D640
  keeps the entity's re-check cooldown consistent with the scaled limit.
Run: python3 -I build_draw_distance.py <base.exe> <out.exe> [factor=2]
"""
import sys, hashlib, pefile
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
BASE_SHA = "240312744dd5855d3e13b4ad11dbf8bcde5962a1011663fa30fe9619469df403"
C1, C2 = 0x47D600, 0x47D640
def asm(code, addr):
    return bytes(Ks(KS_ARCH_X86, KS_MODE_32).asm(code, addr)[0])
def patch_draw_distance(data, k=2):
    pe = pefile.PE(data=bytes(data)); b = pe.OPTIONAL_HEADER.ImageBase
    off = lambda va: pe.get_offset_from_rva(va - b)
    d = bytearray(data)
    assert d[off(0x459f6f):off(0x459f6f)+6] == bytes.fromhex("8b0e3bc87610")
    assert d[off(0x45a072):off(0x45a072)+6] == bytes.fromhex("668b43762bc8")
    for c in (C1, C2): assert d[off(c):off(c)+0x40] == bytes(0x40), "cave not free"
    cave1 = asm(f"imul eax, eax, {k}; mov ecx,[esi]; cmp ecx,eax; jbe 0x459f85; jmp 0x459f75", C1)
    cave2 = asm(f"movzx eax, word ptr [ebx+0x76]; imul eax, eax, {k}; sub ecx,eax; jmp 0x45a078", C2)
    assert len(cave1) <= 0x40 and len(cave2) <= 0x40
    d[off(C1):off(C1)+len(cave1)] = cave1
    d[off(C2):off(C2)+len(cave2)] = cave2
    d[off(0x459f6f):off(0x459f6f)+6] = asm(f"jmp 0x{C1:x}", 0x459f6f) + b"\x90"
    d[off(0x45a072):off(0x45a072)+6] = asm(f"jmp 0x{C2:x}", 0x45a072) + b"\x90"
    return bytes(d)
if __name__ == "__main__":
    src = open(sys.argv[1], "rb").read()
    assert hashlib.sha256(src).hexdigest() == BASE_SHA, "not the expected base exe"
    k = int(sys.argv[3]) if len(sys.argv) > 3 else 2
    open(sys.argv[2], "wb").write(patch_draw_distance(src, k)); print("wrote", sys.argv[2], "factor", k)
