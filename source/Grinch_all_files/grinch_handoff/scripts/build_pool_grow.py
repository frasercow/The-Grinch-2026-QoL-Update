"""Experiment: grow the per-level 0x78-byte slot pool (DAT_004d11e8, FUN_0045af50) by EXTRA slots.
The level loader stores the count at 0x4316a9 (`mov word [0x4d11e8],dx`, dx already includes the +5). All later level tables are laid out
from this count (decompiled.c ~38164), so they shift consistently. Hook -> cave 0x47d3e8. Usage: build_pool_grow.py <in.exe> <out.exe> [extra]"""
import sys, struct, pefile
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
CAVE, HOOK = 0x47d3e8, 0x4316a9
def apply(src, extra=200):
    d = bytearray(src); pe = pefile.PE(data=bytes(src)); base = pe.OPTIONAL_HEADER.ImageBase
    def off(va):
        for s in pe.sections:
            a = base + s.VirtualAddress
            if a <= va < a + s.SizeOfRawData: return s.PointerToRawData + va - a
        raise Exception(hex(va))
    code = bytes(Ks(KS_ARCH_X86, KS_MODE_32).asm(f"add edx, {extra}\n mov word ptr [0x4d11e8], dx\n jmp {0x4316b0:#x}", CAVE)[0])
    assert len(code) <= 24
    o = off(CAVE); assert not any(d[o:o+len(code)]); d[o:o+len(code)] = code
    o = off(HOOK); assert d[o:o+7].hex() == "668915e8114d00"
    d[o:o+7] = b"\xe9" + struct.pack("<i", CAVE - (HOOK + 5)) + b"\x90\x90"
    return bytes(d)
if __name__ == "__main__":
    ex = int(sys.argv[3]) if len(sys.argv) > 3 else 200
    open(sys.argv[2], "wb").write(apply(open(sys.argv[1], "rb").read(), ex)); print("wrote", sys.argv[2], "+%d slots" % ex)
