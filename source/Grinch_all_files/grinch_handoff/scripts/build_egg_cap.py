"""Task A: raise the rotten egg (HUD counter, player var block +0x58) cap from 200 to 800.
Base: builds/current/TheGrinch_borderlessMenu_TEST.exe (SHA-256 240312744d...df403).
Changes (same-length edits, no code cave used):
  VA 0x45d9a4  66 81 FE C8 00        cmp si,0xC8      -> cmp si,0x320   (imm16 at 0x45d9a7)
  VA 0x45d9ab  BE C8 00 00 00        mov esi,0xC8     -> mov esi,0x320  (imm32 at 0x45d9ac)
Run: python3 -I build_egg_cap.py <base.exe> <out.exe>
"""
import sys, hashlib, pefile
BASE_SHA = "240312744dd5855d3e13b4ad11dbf8bcde5962a1011663fa30fe9619469df403"
def patch_egg_cap(data, cap=800):
    pe = pefile.PE(data=bytes(data)); b = pe.OPTIONAL_HEADER.ImageBase
    def off(va): return pe.get_offset_from_rva(va - b)
    d = bytearray(data)
    o1, o2 = off(0x45d9a4), off(0x45d9ab)
    assert d[o1:o1+5] == bytes.fromhex("6681fec800"), "cmp site mismatch"
    assert d[o2:o2+5] == bytes.fromhex("bec8000000"), "mov site mismatch"
    d[o1+3:o1+5] = cap.to_bytes(2, "little")
    d[o2+1:o2+5] = cap.to_bytes(4, "little")
    return bytes(d)
if __name__ == "__main__":
    src = open(sys.argv[1], "rb").read()
    assert hashlib.sha256(src).hexdigest() == BASE_SHA, "not the expected base exe"
    open(sys.argv[2], "wb").write(patch_egg_cap(src))
    print("wrote", sys.argv[2])
